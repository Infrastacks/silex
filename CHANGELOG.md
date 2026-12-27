# Changelog

All notable changes to Silex (`silexc`) are documented in this file.

## [2.5.0] - 2026-12-26

### Vectorized Q4 SIMD Unpack, Workspace `fmt` Ergonomics & Confinement, Immediate Fail-Closed TLS Close & Offline DER CRL Verification (M86–M89)
- **Vectorized Native Q4 Nibble Unpack, 4-Column `q4_matmul`, & `v8bf16` Benchmark (M86):**
  - Added exhaustive `IrType::V8I8` (`8 B`, element `I8`, `memory_align() == 1`, `vector() == true`) in `silex-typeck/src/layout.rs` (removing wildcard arms in `bytes()` and `element()`) and `IrInst::SIMD_UNPACK_Q4X16` (`Cast(SIMD_UNPACK_Q4X16, v8i8) -> V16I8`), eliminating the 16-byte stack unpack slot in `crates/silex-ir/src/lower/numeric.rs` while retaining overflow-safe 8-byte window guards and enclave cleanup.
  - Restricted `V8I8` in `silex-ir/src/verify.rs` strictly to `Load` outputs and same-block `SIMD_UNPACK_Q4X16` operands with matching memory space; updated checked scalarization (`ir.rs`) with an `I8` emitter and exact 35-ID budget (19 extra + 16 output lanes) so Cranelift and SPIR-V continue seeing strictly byte-level loads with zero private-slot bloat.
  - Emitted register-only vectorized nibble unpack (`and 15`, `lshr 4`, `shufflevector <8 x i8>`, `sub 8`) feeding `sdot` in `llvm_ir.rs`, added explicit MLIR `vector<8xi8>` lowering, and replaced silent unknown-cast fallbacks in `mlir.rs`, `gpu.rs`, and `silex-codegen-cranelift/src/lower.rs` with explicit errors.
  - Upgraded [benchmarks/systems/q4_matmul.sx](benchmarks/systems/q4_matmul.sx) to 4-column register blocking, lifting `64×64×1024` throughput **`6.67×`** over `v2.4.0` (`15.73` → **`104.91 GOPS`**, `1,968 B` stripped `.o`, **14.04×** Clang `-O3` and **3.78×** Rust `-O3`, bit-exact parity), and added [benchmarks/systems/bf16_matmul.sx](benchmarks/systems/bf16_matmul.sx) + [benchmarks/run_bf16_matmul.py](benchmarks/run_bf16_matmul.py) (`4.13 GFLOPS` on `128×128×512`, `1,112 B` stripped `.o`, bit-exact round-to-nearest-even `bf16` parity).
- **Workspace `silexc fmt` Explicit `.sx` Files (`F-025`) & Symlink Confinement Hardening (M87):**
  - Enabled `silexc fmt` without `-p`/`--package` to format explicit regular `.sx` files (single or mixed member/non-member batches) and strictly non-member directories (e.g., `tests/`) inside virtual workspaces, closing `F-025`.
  - Refused `silexc fmt` on vendored `.sx` files inside virtual workspaces (even when `vendor/<dep>/silex.toml` exists), parent directories containing members or `vendor/` (e.g., `packages/`), nested virtual workspaces during direct directory descent, and directories disguised with a `.sx` suffix (`fake.sx/`).
  - Hardened `admission::confined` to normalize trailing slashes and `.` components (closing trailing-slash symlink bypasses such as `silexc fmt link/` and `silexc check link/`), removed post-refusal `canonicalize()` reads (unifying symlink refusal codes: `E0513` with `-p`, `E0506` without `-p`), preserved all diagnostics (`E0506` + `E0513`) in mixed batches before any write, and enforced hard enumeration caps (`64` depth, `16,384` entries, `4,096` files, `64 MiB` total bytes).
- **Immediate Fail-Closed `std.tls` Close, `tls_peer_anchor_index`, & Bounded Offline RFC 5280 DER CRL Verification (M88):**
  - Added `closing: bool` (adjacent to `sent_close`, keeping `TlsWireBuf` at `108,416 B` with `0 B` growth) in `std.tls`, reset in `clear_handshake` for buffer reuse. On the first `tls_close()` call — even with queued TX bytes — `w.closing` is set and `w.pending_key_update_reply` is cleared immediately so `tls_peer_leaf_sha256`, `tls_peer_leaf_der`, `tls_peer_spiffe_id`, and `tls_peer_anchor_index` fail closed at once, while `tls_write`, `tls_key_update`, `client_poll`, and `server_poll` return non-destructive `TlsStep::Failed(TlsError::State)` without corrupting queued TX bytes.
  - Stored `verified_anchor` on both server mTLS and client TLS handshakes and exposed `tls_peer_anchor_index(w) -> u8` (`1..=4` when authenticated and open, `0` otherwise).
  - Added pure-Silex bounded offline RFC 5280 v2 DER CRL verification in `std.crypto.x509`: `X509_MAX_CRL_BYTES = 65536`, `X509_MAX_CRL_ENTRIES = 1024`, `X509_MAX_CRL_EXTENSIONS = 16`, `X509RevocationStatus { Good, Revoked }`, and `x509_verify_crl(leaf_der, issuer_der, crl_der, now_utc_secs)` verifying direct issuer CA/`keyCertSign`/`cRLSign` authority, leaf↔issuer signature, strict DER structure & bounds before a single CRL signature check, mandatory v2 & `nextUpdate`, and fail-closed rejection of `deltaCRLIndicator` (`2.5.29.27`), `issuingDistributionPoint` (`2.5.29.28`), entry `certificateIssuer` (`2.5.29.29`), leaf `cRLDistributionPoints` (`2.5.29.31`), and all critical/duplicate extensions.
- **Release Gate (M89):** Bumped workspace and CLI version to `2.5.0`, registered `m86_q4_bf16_simd`, `m87_fmt_workspace`, and `m88_crl_tls_close` in `.github/workflows/{ci,release}.yml`, preserved `#![forbid(unsafe_code)]` across all 10 compiler crates with zero external dependency changes (`44` external / `54` total crates), passed `1,097` workspace tests (`96` suites) + `24` release-mode dual-backend tests + `clippy -D warnings` with `SILEX_CACHE_DIR=""`, and cleared cross-family `Claude Opus 5.6` pre-teardown audits (`0C / 0H / 0M`).

## [2.4.0] - 2026-12-26

### Named Workspace-Member Dependencies, Register-Blocked Quantized SIMD & SPIFFE X.509-SVID Strict mTLS (M82–M85)
- **Named Workspace-Member Dependencies (`F-023`) & CLI Hygiene (`F-024`) (M82):**
  - Replaced raw `DependencySpec.path` with explicit `DepSource { Vendor(String), Workspace(String) }` in `silex-typeck`, enabling `[dependencies.<member>] workspace = true` across sibling virtual `[workspace]` members in a flat closure without vendor duplication.
  - Enforced per-edge capability & alias narrowing across every directed edge in diamond graphs, exact package-root ownership (no `"vendor/"` prefix collisions), single-read `O_NOFOLLOW` source capture shared across hashing and compilation, atomic `O_NOFOLLOW` lockfile writes, strict no-symlink confinement, and closure resource caps (`<= 64` members, `<= 256` directed edges, `<= 256` regular `.sx` files/member, `<= 16 MiB` total captured bytes).
  - Added `-p` / `--package` workspace dispatch to `silexc inspect` and `silexc verify`, colon-free logical workspace debug paths (`workspace/<rel>/...`) preserving `-g` DWARF builds, and exact 1-to-1 `silex.lock` (`workspace:<rel-path>`) binding (while keeping non-workspace lockfiles bit-for-bit unchanged).
  - Fixed `F-024`: `silexc --version`, `silexc --version --no-cache`, and `silexc --no-cache --version` print `silexc 2.4.0` and exit `0`; repeated or unknown `--version` flags fail closed with exit `2`.
- **Register-Blocked Quantized SIMD & `v8bf16`/`v4i32` Inference Primitives (M83):**
  - Added portable `v8bf16` (`16 B`, element-aligned `2 B`) and 7 new intrinsics (`simd_load_bf16x8`, `simd_store_bf16x8`, `simd_bf16x8_to_f32x8`, `simd_f32x8_to_bf16x8`, `simd_load_i32x4`, `simd_store_i32x4`, `simd_add_i32x4`) with exhaustive `Numeric::store()` / `window_width()` checks, full `@enclave` non-leakage and `@dma_shared` (`E0414`) enforcement, cross-block vector SSA verification, and `E0604` SPIR-V rejection for unsupported packed `v8bf16` / `v4i32` operations.
  - Added strictly non-wrapping multi-offset scaled-loop bounds & per-node overflow elision (`base + k * c + d` requiring `c > 0`, `N <= c`, `d <= c - N` in `u128`, `n <= USIZE_MAX / c` for target pointer width, `0 <= k < n`, `base <= len`, `n * c <= len - base`, never accepting wrapping `base + n * c <= len`, and respecting left-to-right evaluation order before RHS guards).
  - Upgraded [benchmarks/systems/q8_matmul.sx](benchmarks/systems/q8_matmul.sx) to a verified 4-column register-blocked `sdot.4s` kernel reaching **`213.72 GOPS`** on `128×128×1024` (`226.72 GOPS` on `64×64×1024`, **1.91× faster** than Clang `-O3` and **3.20× faster** than Rust `-O3`, **0** inner-loop traps) and added [benchmarks/systems/q4_matmul.sx](benchmarks/systems/q4_matmul.sx) (`15.73 GOPS` vs. Clang `-O3` `9.77 GOPS`).
- **SPIFFE X.509-SVID URI SANs, Strict X.509 EKU Policy & TLS 1.3 Peer Identity Binding (M84):**
  - Extended `std.crypto.x509` to parse printable ASCII IA5String URI SANs (`0x86`) under the unified `X509_MAX_SANS = 128` cap (while keeping `X509Purpose::Server` strictly `dNSName`/`iPAddress` only), record KeyUsage `cRLSign`, add `x509_valid_spiffe_id` & `x509_extract_spiffe_id` (`X509_MAX_SPIFFE_ID_BYTES = 2048`, `X509_MAX_SPIFFE_TRUST_DOMAIN_BYTES = 255`, full leaf profile check, non-SPIFFE 0-URI `Ok(false)` ordering), add `X509EkuPolicy { Default, RequireExplicit }` with `x509_verify_step_policy` (rejecting absent EKU and `anyExtendedKeyUsage`, including on pinned self-signed leaves), and track `x509_verified_anchor` (`1..=4`, preserving 5+ anchor compatibility for non-SPIFFE callers).
  - Extended `std.tls` with `tls_server_init_mtls_strict` (domain-separated `mode[1] = 2u8` pin commitment), authenticated `tls_peer_leaf_sha256`, and multi-CA-safe `tls_peer_spiffe_id(..., expected_trust_domain, allowed_anchor_mask, ...)` rejecting cross-CA trust-domain spoofing with `X509Error::Untrusted` and failing closed immediately on `tls_close` / `tls_wire_wipe` — with **`0 B` `TlsWireBuf` growth** (`108,416 B`).
- **Release Gate (M85):** Bumped workspace and CLI version to `2.4.0`, registered `m82_workspace_deps`, `m83_simd_bf16_blocked`, and `m84_spiffe_eku_mtls` in CI, preserved `#![forbid(unsafe_code)]` across all 10 compiler crates with zero new external dependencies (`44` pinned external crates), updated `docs/BENCHMARKS.md` with verified `v2.4.0` Q8/Q4/PVH measurements, and passed full dual-backend workspace tests + cross-family `Claude Opus 5.6` audits (`0C / 0H`).

## [2.3.0] - 2026-12-26

### Vector-Accumulating SIMD, Constant-Time P-256 / TLS 1.3 mTLS, Virtual Workspaces & Bounded `cap Args` (M78–M81)
- **Vector-Accumulating Quantized SIMD & Sound Non-Wrapping Bounds-Check Elision (M78):** Added `simd_dot_acc_i8x16`, `simd_dot_acc_q4x16` (8-byte offset-binary nibbles), and `simd_hadd_i32x4` across both Cranelift (`--dev`) and LLVM/MLIR (`--release`), lowering directly to `@llvm.aarch64.neon.sdot.v4i32.v16i8` (`sdot.4s`) on Apple Silicon and baseline-safe signed widening sequences on all other targets. Added overflow-safe (`idx <= len && N <= len - idx`) scaled-loop bounds-check elision in `silex-refine` requiring non-wrapping `n <= USIZE_MAX / c` with a dedicated solver fuel budget, strict per-slice scoping, cross-block vector SSA verification, preserved `kernel fn` address guards and DMA taint tracking, and updated [benchmarks/systems/q8_matmul.sx](benchmarks/systems/q8_matmul.sx) with zero inner-loop bounds traps.
- **Constant-Time ECDSA P-256 Signing, TLS 1.3 mTLS & X.509/TLS Hardening (M79):**
  - Added `@enclave` constant-time RFC 6979 HMAC-SHA256 ECDSA P-256 signing (`ecdsa_p256_public_key`, `ecdsa_p256_sign_rfc6979`, unmodified `s` matching RFC 6979 Appendix A.2.5 and OpenSSL) using dedicated constant-time arithmetic (`ct_select_u64`, complete projective addition, Fermat inversion) and mandatory `secure_zero` wiping on every exit path.
  - Added `X509Purpose { Server, Client }` and `x509_verify_step_purpose`, `F-021` exact RFC 5280 validity timestamps (`not_before_utc`, `not_after_utc: i64` and `x509_cert_valid_at` enforcing UTCTime `1950–2049` and GeneralizedTime `2050–9999`), `sha384_wipe` (with stack wiping in `sha384` / `sha384_finalize`), and `tls_wire_wipe` (clearing all wire/transcript buffers while `fail()` preserves the sealed fatal alert until explicit wipe).
  - Added TLS 1.3 P-256 server signing (`TlsSignKeyKind`, `tls_server_init_with_kind`) and mutual TLS (`tls_server_init_mtls`, `tls_server_step_mtls`, `tls_client_init_mtls`, `tls_client_step_mtls`, `tls_peer_leaf_der`) with immutable mode/role/pin checks, `TlsError::CertificateRequired` (RFC 8446 alert `116`), extension `50` (`signature_algorithms_cert`) support for RSA PKCS#1 CA chains, and live OpenSSL 3.5.10 interoperability across both backends (`TlsWireBuf` growth `80 B`, max `host_stack` `516 KiB`).
- **Breaking changes (M79):**
  - `X509_MAX_SANS = 128` (`F-022`) is now enforced uniformly across `x509_parse_cert`, `x509_verify_chain`, and incremental `X509ChainVerifier` (rejecting entry 129 and duplicate SAN extensions).
  - `X509UnverifiedCert` adds `pub not_before_utc: i64` and `pub not_after_utc: i64` (`F-021`).
  - `TlsError` adds the `CertificateRequired` variant (RFC 8446 alert `116`).
- **Virtual Multi-Package `[workspace]` Manifests & Bounded `cap Args` (M80):**
  - Added strict virtual `[workspace]` manifests (`E0513_INVALID_WORKSPACE`) with full pre-validation before dispatch, canonical symlink and `<member>/silex.toml` confinement, `vendor/` exclusion, duplicate path/case-insensitive package name rejection, `-p` / `--package` selection (required for `build` and `--diag=sarif`), and atomic lockfile validation.
  - Added hosted `--emit=exe` capability `cap Args` (`cap_args(root)`, `args_count`, `args_copy`) with startup capture (`__silex_args_init` before `cap Sandbox`, failing closed with exit `126` on `argc < 1`, `> 256` user args, or any arg `> 4096` bytes), strict RFC 3629 UTF-8 validation, exact error ordering (`SX_EINVAL=22`, `SX_ERANGE=34`, `SX_EILSEQ=84`, zero bytes written on error), embedded `"Args"` policy descriptor, and tightened `native_verify` rejecting unknown `__silex_*` symbols and unmapped stripped startup pointers (`E0607_BINARY_VERIFY_FAILED`).
- **Release Gate (M81):** Bumped workspace and CLI version to `2.3.0`, registered `m78_simd_perf`, `m79_mtls_p256`, and `m80_workspace_args` in CI, preserved `#![forbid(unsafe_code)]` across all 10 compiler crates with zero new external dependencies (`44` pinned external crates), updated `docs/BENCHMARKS.md` with verified `v2.3.0` `q8_matmul` measurements, and passed full dual-backend workspace tests + cross-family `Claude Opus 5.6` audits (`0C / 0H`).

## [2.2.0] - 2026-12-26

### Inference-Class Systems Primitives: Floating-Point/SIMD, GPU `@gpu_shared` Race Checking & Freestanding Micro-VM Boot Harness (M74–M77)
- **Deterministic Floating-Point & Portable SIMD / Quantized Math (M74):** Added `f32`, `f64`, storage-only `f16`/`bf16`, bit-conversion weight-loading intrinsics (`f32_from_bits`/`to_bits`, `f16_*`, `bf16_*`), saturating non-trapping `f32_to_i32_sat`, fixed-width portable SIMD vector types (`v4f32`, `v8f32`, `v8f16`, `v16i8`, `v4i32`), overflow-free element-aligned slice loads/stores, zero-`libm` deterministic scalar activations (`f32_sqrt`, `f32_rsqrt`, `f32_exp`, `f32_sin`, `f32_cos`), fixed-order `simd_hadd_*`, unfused `simd_mul_add_*` (`-ffp-contract=off`), and quantized dot products (`simd_dot_i8x16`, interleaved `simd_dot_q4x16`) across both Cranelift (`--dev`) and LLVM/MLIR (`--release`) backends, with NaN-safe refinement soundness, DMA taint propagation on SIMD stores, enclave temporary wiping, and `benchmarks/systems/q8_matmul.sx`.
- **GPU `@gpu_shared` Tiling, Uniform Barriers & Static/Sim Race Checking (M75):** Added workgroup-local `@gpu_shared` SRAM with configurable SRAM budget (`E0238_GPU_SHARED_BUDGET`) and mandatory compiler-emitted entry/exit zeroing, intra-workgroup `gpu_barrier()`, `gpu_warp_shuffle_xor_f32`, tiled `gpu_mma_f16_f32`, IR-level joint data-and-control-dependence barrier divergence checking (`E0237_GPU_BARRIER_DIVERGENCE`), launch-wide `@gpu` + barrier-epoch `@gpu_shared` static data-race checking (`E0219_GPU_DATA_RACE`), typed `.f32`/`.rn` PTX lowering with `.reqntid`/`.maxntid` + y/z dimension guards, SPIR-V `Workgroup`/`OpControlBarrier` lowering (failing closed with `E0604` where unsupported), and phase-lockstep `--gpu=sim` dynamic race detection with launch-unique `u64` global thread IDs.
- **Minimal Bootable `--freestanding` Micro-VM Image Harness (M76):** Added `--boot-format=pvh|multiboot2` for `--freestanding --release --emit=exe --target=x86_64-unknown-none-elf` via a pure-Rust ELF64 image builder (`boot_image.rs`, `E0609_BOOT_IMAGE_LINK_FAILED`) with single 32-bit protected-mode entry `_start32`, 4 KiB hardware `W^X` page tables (`.text` R+X, `.rodata`/page tables R+NX, unmapped 4 KiB stack guard page immediately below stack, stack/`.data`/`.bss` R+W+NX), `CR3`/`CR4.PAE`/`EFER.LME|NXE`/`CR0.PG|WP`, SSE/MXCSR/IDTR setup, built-in stack-measured `mem*` helpers, and `examples/freestanding_vm/main.sx` producing a **12,288 B (`12 KiB`)** bootable PVH micro-VM image.
- **Empirical `silex-infer v0.2.0` Friction Fixes (`F-017`–`F-020`):**
  - `F-017`: Added `sha256_wipe` and `sha512_wipe` in `std.crypto.hash` (plus stack wiping in `compress32`/`compress64` and `finalize`).
  - `F-018`: Added `x509_parse_cert` returning `Result[X509UnverifiedCert, X509Error]` in `std.crypto.x509` with strict single-DER bounds and canonical length checks.
  - `F-019`: Added `tls_client_init_pinned` in `std.tls` storing a SHA-256 verification-input commitment digest verified on every `tls_client_step`.
  - `F-020`: Added `net_tcp_shutdown_write` (`shutdown(fd, SHUT_WR)`) with per-slot TCP locks and full handle generation validation in the reactor.
- **Release Gate (M77):** Bumped workspace and CLI version to `2.2.0`, registered `m74_simd`, `m75_gpu_shared`, and `m76_freestanding_vm` in CI, preserved `#![forbid(unsafe_code)]` across all 10 compiler crates with zero new external dependencies, and passed full dual-backend workspace tests + cross-family `Claude Opus 5.6` soundness audits.

## [2.1.0] - 2026-12-25

### Pure-Silex Cryptography, RFC 8446 TLS 1.3 & Systems Hardening (M68–M73)
- **Sans-I/O RFC 8446 TLS 1.3 client and Ed25519 server (`std.tls`, M72):** Added pure-Silex TLS 1.3 over caller-supplied transport and one-shot `@enclave` entropy with `linear struct TlsSecrets@enclave` (compile-time prevention of copying or aliasing a live `TlsSecrets` state and its `send_seq`/`recv_seq` counters), `tls_secrets_wipe` / `tls_secrets_drop`, X25519, the three AEAD suites (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`), incremental X.509 verification (≤ 1 PK op per step), non-blocking short-write draining, independent per-direction `KeyUpdate`, and authenticated `close_notify` shutdown. Verified across 42 live OpenSSL 3.5 handshakes and adversarial negative suites on both Cranelift (`--dev`) and LLVM/MLIR (`--release`) backends.
- **Pure-Silex `std.crypto.*` & strict X.509v3 verifier (M71):** Added eight embedded modules (`hash`, `hkdf`, `aead`, `x25519`, `ed25519`, `ecdsa`, `rsa`, `x509`): streaming SHA-256/384/512, HMAC/HKDF-Expand-Label, constant-time secret-key and tag operations (verify-before-decrypt ChaCha20-Poly1305, bitsliced AES-128/256-GCM with barrier-protected constant-time GHASH, X25519, Ed25519 signing, and constant-time tag/zero comparisons), verify-only ECDSA P-256/P-384 & RSA-PSS/PKCS#1 v1.5 (2048–4096-bit), and strict resumable DER/X.509v3 chain verification with early trust-anchor matching.
- **Breaking change (M70):** `std.json` (`json_validate`, `json_object_get_*`, `json_validate_with_limit`) now enforces a fail-closed default cap of `256` active keys across open ancestor objects (`max_members <= 256`) and a `1,048,576`-scalar duplicate-key comparison budget (`JSON_MAX_DUP_SCAN_BYTES`) to bound active-key and duplicate-key scan work while keeping `std.json` within default bare-metal and wasm32 stack budgets.
- **Unified streaming `std.http` & `std.json` cursor/writer (M70):** Added `http_parse_request_head`, `http_parse_response_head` (rejecting `CONNECT` fail-closed), incremental `ChunkDecoder`, incremental WHATWG `SseParser`, validated index-only `JsonCursor`, and fail-closed `JsonWriter`.
- **Breaking change (M69):** `silexc build --emit=exe --name my-app` now writes `my-app` verbatim instead of normalizing hyphens to underscores. Update scripts that expect `my_app`. Library and C header names still use underscores. JSON and verbose output report the executable path.
- **Breaking change (M69):** Each flat vendor edge must now explicitly grant the capabilities its child declares; existing manifests with unforwarded intermediate edges will fail closed with `E0503` until explicit grants are added on intermediate edges. Callers constructing raw sandbox policy structs directly must also migrate from Sandbox Policy ABI v1 to ABI v2 (which adds `allow_rng` bit 2).
- **Native `cap Clock`, `cap Rng`, Sandbox Policy v2 & manifest ergonomics (M69):** Added isolated `silex_rt_clock.c`/`silex_rt_rng.c` runtimes (`clock_utc_secs`, `clock_monotonic_ns`, `rng_fill`, `rng_fill_enclave`), Sandbox Policy ABI v2 (`allow_rng` bit 2) with bounded Linux seccomp filter, root `[config]` (`E0512_INVALID_CONFIG`), forwarded `[policy_aliases]`, multiline TOML arrays, and `silexc test --allow-caps`.
- **Compiler & enclave hardening (M68):** Added parameter-only `let _: cap Declassify` in embedded `std.*`, inline non-elidable `secure_zero` (verified in Cranelift, LLVM `-O2`, and Wasm disassembly), host in-place large-aggregate initialization with `W0601_LARGE_HOST_STACK`, `fs_read_enclave`, call-free scalar slice endpoint precision, and unified sandbox failure diagnostics (`stage=<name> errno=<N>`).
- **Release gate & verification (M73):** Bumped workspace and CLI version to `2.1.0` with zero external dependency drift (`44` external / `54` total crates), `#![forbid(unsafe_code)]` across all 10 compiler crates, full dual-backend M68–M72 verification, and cross-family release audit.

## [2.0.0]

### Phases 14–16 — Standalone Agent-Authored Systems Runtime (M60–M67)
- **Native host I/O & capability-confined runtime (M60–M61):** Added standalone `--emit=exe` native executables with kernel-enforced `cap Fs[Mode, Root]` (`openat2` `RESOLVE_BENEATH`/`O_NOFOLLOW` on Linux; `O_NOFOLLOW` + per-component `fstat` confinement on macOS) and linear `FileHandle`, plus `cap Net[AllowHost / Listen]` with native POSIX sockets, loopback/IPv4/IPv6 allowlists, and `epoll`/`kqueue` event loops.
- **Process isolation & kernel-enforced startup confinement (M62):** Added pinned `cap Proc[Exec("<abs-path>")]`, linear `ProcHandle` / `PipeRead` / `PipeWrite` handles, and root-only `cap Sandbox` startup confinement via Landlock + seccomp-bpf on Linux (`x86_64`, kernel ≥ 6.2) and Seatbelt on macOS (`aarch64`). Enforces compile-time mutual exclusion preventing sandboxed executables from holding `Proc` or `Net` or combining `Proc` with `Fs[ReadWrite]`.
- **Structured concurrency & enclave atomics (M63):** Added `cap Thread` with scoped `thread_spawn`/`thread_join` (`ThreadHandle[R]`), cross-thread `SpscChannel` endpoint transfer, and `@enclave` `AtomicU32`/`AtomicU64` (`new`/`load`/`store`/`fetch_add`).
- **Embedded zero-ambient-authority standard library (M64):** Shipped five caller-storage `std.*` modules (`std.collections`, `std.io`, `std.json`, `std.cbor`, `std.http`) with zero hidden heap allocation and zero ambient authority.
- **Offline executable verification & runtime hardening (M65):** Added `silexc verify <exe> --manifest <silex.toml> [--expected-sha256 <hex>] [--json]` verifying immutable embedded `silex_policy` descriptors against manifest grants, `cap Stdio` (`stdio_take`), timed pipe reads and process waits (`pipe_read_timeout`, `proc_wait_timeout` returning `ProcExit`), `wrapping_mul_u64`, and compile-time thread transfer limits.
- **Flagship standalone proof (`examples/silex-shell/`, M66):** Added a complete multi-process standalone Silex application: a loopback HTTP proxy (`Net` + `Thread` only) delegating worker execution to a locked `approval` service (`Proc[Exec]`), delegating secret auth & RFC 8032 Ed25519 deterministic CBOR receipt signing to a locked `signer` service (`Fs[ReadOnly]` + `Declassify` + pure-Silex constant-time `ed25519`), and executing a kernel-confined `silex-shell-worker` (`Sandbox` + `Stdio` + `Fs[ReadOnly]` + `Thread`). Also added locked service grants (`pub fn(let root: RootCap, ...)`) with strict authority and `@enclave` non-interference isolation.
- **Tier 1 native targets & release gates (M67):** Targets Linux `x86_64` (kernel ≥ 6.2) and macOS `aarch64` across both `Cranelift` (dev) and `LLVM/MLIR` (release) backends, gates signed release archives on both Linux and macOS test suites (`needs: [test, build]`) plus exact binary `--version` matching, and preserves `#![forbid(unsafe_code)]` across all 10 compiler crates with zero external dependency drift (`44` external crates). Full RFC 8446 TLS 1.3 (`std.tls`) is planned for `v2.1.0`.

## [1.1.0]

### Phase 13 — Embedded Scale, Ergonomics & Tooling (M56–M59)
- **Package-name artifact emission & fail-closed manifest validation (M56, M58):** Package builds now derive emitted `.a`, `.h`, `.wasm`, and `.caps.json` basenames from `[package] name` in `silex.toml` (falling back to the directory name when absent, with `--pkg-name` / `--name` taking priority). **Note for existing package builds:** host link scripts (e.g. `build.rs`) that previously linked the directory basename should link the sanitized `[package] name` instead. Invalid or empty `[package] name` values now fail closed with `E0509_INVALID_CAP_POLICY`.
- **Liveness-aware stack coalescing & bare-metal `.stack_sizes` verification (M56, M58):** Coalesces non-overlapping local/temporary stack slots in the static stack budget estimator so multi-stage parsers fit inside the default `4,096 B` 32-bit budget, and adds post-codegen `.stack_sizes` call-graph + alignment-padding verification on bare-metal release builds (`E0606_STACK_BUDGET_EXCEEDED`).
- **MVS & C ABI ergonomics and diagnostic fix-its (M56):** Added scoped inline mutable slice views (`inout arr[..]`), two-phase scalar `copy` evaluation alongside `inout` borrows, `copy` mode on scalar `export "C"` parameters, and actionable `--diag=json` / `help:` fix-it hints for `E0201`, `E0301`, and `E0112`.
- **Large-codebase type-system ergonomics (M57):** Added chained associated-type projections (`T::A::B`, depth cap `16` via `E0113`) and direct method calls on `T::X`, built-in compiler-enforced structural `Copy` trait bound (`E0235_BUILTIN_TRAIT_FORBIDDEN` anti-forgery), and bounded zero-heap `dyn Trait[T1, T2, ...]` (`1..=64` concrete members, `E0236_INVALID_DYN_TRAIT`) lowered to inline stack tagged unions and exhaustive static `match` dispatch while preserving linearity, `@enclave` memory-space joins, capability unions, contracts, and stack budgets.
- **Full DWARF 4 debugging on both backends (M58):** Emits full DWARF 4 local variable and type metadata (`!DIBasicType`, `!DICompositeType`, `!DIDerivedType`, `!DILocalVariable`, `llvm.dbg.declare`/`llvm.dbg.value`) on LLVM/MLIR (`--release -g`) and pure safe-Rust ELF/Mach-O DWARF 4 sections on Cranelift (`-g`), normalized under `/silex` with zero new `Cargo.lock` dependencies.
- **Reproducible signed release packaging (M58, M59):** Added deterministic `scripts/package-release.sh` (with `--remap-path-prefix`, SHA-256 checksums, and OpenSSH Ed25519 `ssh-keygen -Y sign`/`verify`) and a tag-gated `.github/workflows/release.yml` separating zero-secret builds from `environment: release` signing.

## [1.0.0]

### Phase 12 — General Availability (M50–M52)
- **Release governance (M52)** adds licensing and attribution, private security reporting, release verification instructions and read-only CI for fork pull requests.
- **Associated-type declaration bounds (M50):** Support single-level user-declared trait bounds on trait associated types (`trait Container { type Item: Hashable; }`), proved once per `impl` at declaration time in the trait's defining module (`E0228` on failure, `E0233` on unsupported bound forms).
- **Fail-closed object cache tool-hash fast-path (M50):** Sidecar `(path, dev, ino, size, mtime_ns, ctime_ns) -> sha256` with `fstat` re-check, 1 MiB minimum size, 2-second `ctime` age guard, and mode `0600` enforcement.
- **Hosted Linux CI & hygiene hardening (M50):** Fixed `m35` Linux disassembler discovery, removed host-home paths from contributor docs, expanded dynamic credential scanning in `m49`, and enforced `[lints] workspace = true` across all 10 member manifests.
- **Public documentation suite & packaging metadata (M51):** Added `GETTING_STARTED.md`, `LANGUAGE_GUIDE.md`, `CLI_AND_DIAGNOSTICS.md`, `SECURITY_ARCHITECTURE.md`, and `CHANGELOG.md`; refreshed `README.md`, `SPEC.md`, `BENCHMARKS.md`, and `skills/silex/SKILL.md`; populated workspace crate packaging metadata (`publish = false`, `rust-version = "1.96"`, `Apache-2.0 OR MIT`); added automated doc-code, error-code, link, and metadata verification (`crates/silexc/tests/m51.rs`).

## [0.11.0] — Phase 11 (M46–M49)
- Associated-type equality bounds `T: Trait[Item = U]` (`E0234_ASSOC_TYPE_MISMATCH`).
- Universal range contracts `(forall i in lo..hi: P)` for single `@host` views in `requires`, `ensures`, and loop invariants.
- Linear root-indexed WASI file handles `WasiFd[Root("/in")]` with exact root matching across calls (`benchmarks/wasi_fs_relay/`).
- Offline `Cargo.lock` external dependency digest check, tracked blob hygiene scan, schema version checks, and manual CI contract verification (`m49`).

## [0.10.0] — Phase 10 (M42–M45)
- Trait associated types (`type Item;`) and generic default trait methods.
- Direct recursive descent proofs with `decreases` and `recursion_descent_proven` inspection output (`E0708_UNSUPPORTED_RECURSION_DESCENT`).
- Multi-producer single-consumer 64-byte CPU ring (`core.dma_mpsc`) and exact WASI preopen name matching (`Err(76)` on mismatch).
- Opt-in native release Clang object cache (`--cache-dir`, `--stats`, bypassed under `LD_*`/`DYLD_*`, `--locked`, `--no-cache`, dev, and WASM).

## [0.9.0] — Phase 9 (M38–M41)
- Strict unsigned loop termination descent proofs (`decreases`, `E0707_DECREASES_DESCENT`).
- Coherent CPU DMA fetch-add and compare-and-swap atomics and separated 64-byte SPSC ring (`core.dma_ring`).
- Linear `WasiFd` handles with checked relative paths for `wasi_path_open_ro` / `wasi_path_open_create`.
- Generic trait declarations and native DWARF 4 line tables (`-g` / `--debug-info` under `/silex`).

## [0.8.0] — Phase 8 (M34–M37)
- Loop invariant entry (`E0705`) and preservation (`E0706`) checks for `while` and `for`.
- Volatile POD DMA transfers (`dma_read_pod` / `dma_write_pod`), device fences, and descriptor ring.
- Const-generic method specialization across `core.codec` and `core.ring` (`E0805_GENERIC_INSTANTIATION_LIMIT`).
- Opt-in local clean-pass verification cache for `silexc check` (`--cache-dir`, `--no-cache`, `--stats`).

## [0.7.0] — Phase 7 (M30–M33)
- Contracts with scalar struct fields, `old(self.field)` entry values, and early-exit proofs.
- Split host SPSC channels (`spsc_channel_new` / `spsc_split`) and volatile atomic DMA status words.
- Bounded WASI stdio reads/writes (`wasi_fd_read` / `wasi_fd_write`).
- Inherent methods with explicit `let`/`copy`/`inout`/`sink self` receivers and static dispatch.

## [0.6.0] — Phase 6 (M26–M29)
- Unconditional ELF32, ELF64, and ARM64 Mach-O verification of objects and archives before publication (`E0607_BINARY_VERIFY_FAILED`).
- Function contracts (`requires` / `ensures`) with call-site proofs, return proofs, and bounds-check elimination.
- Contracted TLV parser benchmark and WASI entropy digest workload (`wasm32-wasip1` `Clock` + `Rng`).

## [0.5.0] — Phase 5 (M22–M25)
- `@scoped` structs, typed `arena_alloc_slice`, and arena-backed `SliceVec`.
- WebAssembly release builds for `wasm32-unknown-unknown` (zero imports) and `wasm32-wasip1` with `wasm_verify`.
- `inspect --json` schema v1 and SARIF `2.1.0` diagnostics with UTF-16 columns.
- Systems benchmarks (`framed_codec`, `state_root`) and ELF32 RISC-V CI verification.

## [0.4.0] — Phase 4 (M18–M21)
- Capability-free embedded `core.*` modules (`core.bytes`, `core.collections`, `core.hash` with SHA-256).
- Offline vendored package graph, `silexc lock`, `--locked`, transitive capability checks, and standalone `silex-fmt`.
- Typed memory spaces (`@host`, `@enclave`, `@dma_shared`, `@gpu`), PTX/SPIR-V emission, and sequential CPU GPU simulation (`--gpu=sim`).
- Static traits with associated constants and default methods.

## [0.3.0] — Phase 3 (M16–M17)
- Type and `const` generics, static trait bounds, module coherence, bounded monomorphization, and parser/AST depth limits (`E0113`).
- Target-sized layouts, static stack budgets (`E0606`), and bare-metal targets (`riscv32imac-unknown-none-elf`, `thumbv7em-none-eabihf`, `x86_64-unknown-none-elf`, `aarch64-unknown-none-elf`).

## [0.1.0]–[0.2.0] — Phases 0–2
- Bootstrap `silexc` compiler in Rust with `#![forbid(unsafe_code)]`.
- Lexer, parser, AST, structured JSON diagnostics (`--diag=json` schema v1), MVS alias checker, linear type checker, memory-space non-leakage checker, capability checker, refinement verifier, Cranelift dev backend, and LLVM/MLIR release backend.
- Standalone Dynamo confidential-compute parity suite (`benchmarks/dynamo-confidential/`).
