# Silex Roadmap (`v1.1.0` – `v2.5.0`)

Silex `v1.0.0` delivered the core language, proof engine, dual compiler backends (Cranelift + LLVM/MLIR), zero-unsafe compiler workspace (`#![forbid(unsafe_code)]`), binary verification (`native_verify` / `wasm_verify`), and embedded high-assurance core workflow.

This roadmap charts four releases:

- **`v1.1.0` (Phase 13, M56–M59):** Backward-compatible compiler ergonomics, precision, debugging, and distribution driven directly by real-world dogfooding (`silex-verify`).
- **`v2.0.0` (Phases 14–16, M60–M67):** Capability-gated native OS I/O, process/sandbox isolation, structured concurrency, and a zero-ambient-authority standard library — enabling full standalone agent-authored security runtimes in pure Silex.
- **`v2.1.0` (M68–M73):** Compiler & enclave hardening, native `cap Clock`/`cap Rng`, streaming `std.http` & bounded `std.json`, pure-Silex `std.crypto.*`, and sans-I/O RFC 8446 TLS 1.3 (`std.tls`).
- **`v2.2.0` (M74–M77):** Deterministic floating-point & portable SIMD/quantized math, GPU `@gpu_shared` tiling with barrier/race checking, freestanding PVH/Multiboot2 micro-VM boot harness, and empirical `silex-infer v0.2.0` friction fixes (`F-017`–`F-020`).
- **`v2.3.0` (M78–M81):** Vector-accumulating quantized SIMD & sound non-wrapping bounds-check elision, constant-time RFC 6979 ECDSA P-256 signing & TLS 1.3 mTLS, X.509 `F-021`/`F-022` + `sha384_wipe`/`tls_wire_wipe`, virtual `[workspace]` manifests (`E0513`), and bounded hosted `cap Args`.
- **`v2.4.0` (M82–M85):** Named sibling workspace-member dependencies (`F-023`) & `--version --no-cache` (`F-024`), register-blocked quantized SIMD (`213.72 GOPS` `q8_matmul`, `q4_matmul`), `v8bf16`/`v4i32` primitives with strictly non-wrapping multi-offset bounds/overflow elision, and SPIFFE X.509-SVID URI SANs, strict EKU mTLS (`tls_server_init_mtls_strict`) & multi-CA peer identity binding (`tls_peer_spiffe_id`, `tls_peer_leaf_sha256`).
- **`v2.5.0` (M86–M89):** Vectorized native Q4 nibble unpack (`V8I8` + `SIMD_UNPACK_Q4X16`, `104.91 GOPS` 4-column `q4_matmul`, `bf16_matmul` benchmark), `F-025` workspace `silexc fmt` explicit `.sx` files & trailing-slash symlink confinement hardening, immediate fail-closed `std.tls` `tls_close()` + `tls_peer_anchor_index`, and pure-Silex bounded offline RFC 5280 DER CRL verification (`x509_verify_crl`).

---

## Release 1: `v1.1.0` — Embedded Scale, Ergonomics & Tooling (Phase 13)

### M56 — Empirical Compiler & Ergonomic Fixes (`silex-verify` Friction Log)
1. **Package-name artifact emission:** Derive emitted `.a`, `.h`, and `.caps.json` basenames from `[package] name` in `silex.toml` when present, rather than the parent directory name.
2. **Liveness-aware stack-slot coalescing (`E0606`):** Coalesce non-overlapping local/temporary stack slots in the static stack budget estimator so multi-stage binary parsers stay within the default `4,096 B` 32-bit WASM/MCU budget.
3. **Inline mutable slice views (`inout arr[..]`):** Support scoped `inout arr[..]` sugar and add a targeted fix-it hint to `E0201_SECOND_CLASS_FORBIDDEN` (`use 'let', not 'var', for MutSlice views`).
4. **Two-phase scalar `copy` evaluation alongside `inout`:** Allow reading a `copy` scalar field of a struct in the same call that borrows that struct `inout` (e.g. `read_tlv(der, c.end, limit, inout c)`), evaluating the scalar copy before taking the mutable borrow.
5. **Scalar `copy` on `export "C"` parameters:** Accept `copy` mode on scalar C ABI parameters (equivalent to `let` at the C ABI).
6. **Actionable `--diag=json` hints for linear consumption:** Include concrete destructuring guidance (`let Name { .. } = sink value;`) on `E0301_LINEAR_NOT_CONSUMED` and `E0112_INVALID_CALL_ARG_MODE`.

### M57 — Large-Codebase Type-System Ergonomics
- Chained associated-type projections (`T::A::B`) and direct method calls on `T::X`.
- Built-in `Copy` trait bound and bounded `dyn Trait` / ergonomic static enum-dispatch with zero hidden heap allocations.

### M58 — Debugging, Distribution & Companion Showcase
- Full DWARF local variable and type descriptions (`!DILocalVariable` / `llvm.dbg.value`) + Cranelift DWARF emission.
- Signed prebuilt `silexc` release binaries for Tier 1 native hosts (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`).
- Companion `silex-verify` repository with hosted CI verifying native Rust/Python and zero-import `wasm32-unknown-unknown` parity.

### M59 — `v1.1.0` General Availability
- Cross-family soundness audit (`0 Critical / 0 High`), 8/8 hosted CI targets green, Ed25519-signed `v1.1.0` tag and release evidence.

---

## Release 2: `v2.0.0` — Standalone Agent-Authored Systems Runtime (Phases 14–16)

### Phase 14 — Capability-Gated Native Host I/O
- **M60 — Native `cap Fs[Mode, Root]` Runtime:** Port `WasiFd[Root("...")]` confinement to native Linux (`openat2` with `RESOLVE_BENEATH` / `O_NOFOLLOW`) and macOS (`O_NOFOLLOW` + per-component `fstat` confinement) with linear `FileHandle` (exact-once close).
- **M61 — Native `cap Net[AllowHost]` Runtime:** Wire `NetAllowHost(host)` and `NetListen(addr)` to native POSIX sockets and `epoll`/`kqueue` event loops. Full RFC 8446 TLS 1.3 (`std.tls`) is planned for `v2.1.0` as a separate pure-Silex layer over `TcpStream`, outside `silex_rt_net.c`.

### Phase 15 — Process Isolation & Structured Concurrency
- **M62 — [Native processes and startup confinement](SPEC.md#native-processes-and-startup-confinement)** provides pinned `Proc[Exec(...)]` grants, linear process and pipe handles, and root-only `Sandbox` startup. Linux uses Landlock and seccomp-bpf. macOS uses Seatbelt. Verify the Clang-built runtimes on Linux 6.2 or later before tagging v2.0.0.
- **M63 — [Structured threads and enclave atomics](SPEC.md#structured-threads-and-enclave-atomics)** adds the `Thread` grant, scoped `ThreadHandle[R]`, cross-thread SPSC endpoints and enclave load, store and fetch-add. Verify both backends and the Clang-built M62 and M63 runtimes on Linux 6.2 or later before tagging v2.0.0.

### Phase 16 — Standard Library, Verification & Flagship Standalone Runtime
- **M64 — Zero-Ambient-Authority Standard Library:** Implemented fixed collections, byte cursors, JSON, deterministic CBOR and HTTP/1.1 in five embedded `std.*` modules. All use caller storage and the core package policy.
- **M65 — [Offline executable verification](CLI_AND_DIAGNOSTICS.md#offline-executable-verification)** adds immutable package policies, optional SHA-256 pinning, sandboxed FIFO channels, timed reads and waits, wrapping multiplication and compile-time thread transfer limits.
- **M66 — [Flagship Standalone Proof](../examples/silex-shell/README.md) (complete).** The Silex proxy authenticates loopback requests, runs a confined file worker and signs deterministic CBOR receipts with Ed25519. The integration test verifies both binaries, kernel confinement and receipt signatures.
- **M67 — `v2.0.0` General Availability:** Version bump to `2.0.0`, cross-family release audit, Linux `x86_64` (kernel ≥ 6.2) + macOS `aarch64` dual-backend release gates (`needs: [test, build]`), signed `v2.0.0` release, and public documentation launch.

---

## Release 3: `v2.1.0` — Pure-Silex Cryptography, RFC 8446 TLS 1.3 & Systems Hardening (M68–M73)

- **M68 — Compiler & Enclave Hardening:** Parameter-only `let _: cap Declassify` in embedded `std.*`, inline non-elidable `secure_zero`, host in-place large-aggregate init (`W0601_LARGE_HOST_STACK`), `fs_read_enclave`, call-free scalar slice endpoint precision, and unified sandbox failure diagnostics (`stage=<name> errno=<N>`).
- **M69 — Native `cap Clock`/`cap Rng`, Sandbox Policy v2 & Manifest Ergonomics:** Isolated `silex_rt_clock.c`/`silex_rt_rng.c` runtimes, `rng_fill_enclave`, Sandbox Policy ABI v2 (`allow_rng`), strict monotonic flat-vendor capability narrowing, root `[config]` (`E0512_INVALID_CONFIG`), forwarded `[policy_aliases]`, multiline TOML arrays, literal `--name` on `--emit=exe`, and `silexc test --allow-caps`.
- **M70 — Unified Streaming `std.http` & Bounded `std.json`:** `http_parse_request_head`, `http_parse_response_head` (fail-closed `CONNECT`), incremental `ChunkDecoder` & WHATWG `SseParser`, bounded `std.json` (`max_members <= 256`, `JSON_MAX_DUP_SCAN_BYTES = 1,048,576`), validated index-only `JsonCursor`, and fail-closed `JsonWriter`.
- **M71 — Pure-Silex `std.crypto.*` & X.509v3 Verifier:** Streaming SHA-256/384/512, HMAC/HKDF-Expand-Label, constant-time secret-key/tag operations (verify-before-decrypt ChaCha20-Poly1305, bitsliced AES-128/256-GCM with barrier-protected constant-time GHASH, X25519, Ed25519 signing), verify-only ECDSA P-256/P-384 & RSA-PSS/PKCS#1 v1.5 (2048–4096-bit), and strict resumable `X509ChainVerifier`.
- **M72 — Sans-I/O RFC 8446 TLS 1.3 (`std.tls`):** Pure-Silex TLS 1.3 client and Ed25519 server with `linear struct TlsSecrets@enclave`, one-shot 64-byte enclave entropy, X25519, the three AEAD suites (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`), incremental verification, non-blocking short-write draining, independent per-direction `KeyUpdate`, authenticated `close_notify`, and 42 live OpenSSL 3.5 interop handshakes across both backends.
- **M73 — `v2.1.0` General Availability:** Version bump to `2.1.0`, zero external `Cargo.lock` drift (`44` external / `54` total crates), dual-backend M68–M72 release gate, cross-family release audit, and Ed25519-signed `v2.1.0` release archives via `release.yml`.

---

## Release 4: `v2.2.0` — Inference-Class Systems Primitives & Micro-VM Boot Harness (M74–M77)

- **M74 — Deterministic Floating-Point & Portable SIMD / Quantized Math:** `f32`/`f64`, storage-only `f16`/`bf16`, bit-conversion weight loaders, saturating `f32_to_i32_sat`, fixed-width portable SIMD (`v4f32`, `v8f32`, `v8f16`, `v16i8`, `v4i32`), zero-`libm` deterministic activations (`f32_sqrt`, `f32_rsqrt`, `f32_exp`, `f32_sin`, `f32_cos`), unfused `simd_mul_add_*`, quantized dot products (`simd_dot_i8x16`, `simd_dot_q4x16`), NaN-safe refinement soundness, DMA taint propagation on SIMD stores, enclave temporary wiping, and `benchmarks/systems/q8_matmul.sx`.
- **M75 — GPU `@gpu_shared` Tiling, Uniform Barriers & Static/Sim Race Checking:** Workgroup-local `@gpu_shared` SRAM (`E0238_GPU_SHARED_BUDGET`, mandatory entry/exit zeroing), `gpu_barrier()`, `gpu_warp_shuffle_xor_f32`, `gpu_mma_f16_f32`, IR-level joint data+control-dependence barrier divergence checking (`E0237_GPU_BARRIER_DIVERGENCE`), launch-wide `@gpu` + barrier-epoch `@gpu_shared` static data-race checking (`E0219_GPU_DATA_RACE`), typed PTX/SPIR-V lowering, phase-lockstep `--gpu=sim` race detection, and `F-020` (`net_tcp_shutdown_write`).
- **M76 — Freestanding Micro-VM Boot Harness & `F-017`–`F-019`:** Pure-Rust ELF64 PVH/Multiboot2 image builder (`--boot-format=pvh|multiboot2`, `E0609_BOOT_IMAGE_LINK_FAILED`) with single 32-bit `_start32` entry, 4 KiB hardware `W^X` paging + unmapped 4 KiB stack guard page, SSE/MXCSR/IDTR init, `examples/freestanding_vm/main.sx` (12 KiB PVH image), `sha256_wipe`/`sha512_wipe` (`F-017`), `x509_parse_cert` (`F-018`), and `tls_client_init_pinned` (`F-019`).
- **M77 — `v2.2.0` General Availability:** Version bump to `2.2.0`, zero external `Cargo.lock` drift (`44` external / `54` total crates), `#![forbid(unsafe_code)]` across all 10 compiler crates, full dual-backend M74–M76 release gate, and cross-family `Claude Opus 5.6` soundness audits.

---

## Release 5: `v2.3.0` — Vector-Accumulating SIMD, TLS 1.3 mTLS, Virtual Workspaces & `cap Args` (M78–M81)

- **M78 — Vector-Accumulating Quantized SIMD & Sound Non-Wrapping Bounds-Check Elision:** `simd_dot_acc_i8x16`, `simd_dot_acc_q4x16`, `simd_hadd_i32x4`, direct Apple Silicon `@llvm.aarch64.neon.sdot.v4i32.v16i8` lowering, sound overflow-free scaled-loop bounds-check elision (`n <= USIZE_MAX / c`), and zero-bounds-trap `q8_matmul.sx`.
- **M79 — Constant-Time P-256 Signing, TLS 1.3 mTLS & X.509/TLS Hardening:** `@enclave` constant-time RFC 6979 ECDSA P-256 signing (`ecdsa_p256_public_key`, `ecdsa_p256_sign_rfc6979`), `X509Purpose { Server, Client }`, `F-021` exact validity timestamps, `F-022` unified 128-SAN cap, `sha384_wipe`/`tls_wire_wipe`, TLS 1.3 P-256 server + mTLS (`tls_server_init_mtls`, `tls_client_init_mtls`, `tls_peer_leaf_der`), and live OpenSSL 3.5 interoperability.
- **M80 — Multi-Package `[workspace]` Manifests & Bounded `cap Args`:** Strict virtual `[workspace]` manifests (`E0513_INVALID_WORKSPACE`, `-p`/`--package`, symlink & `vendor/` confinement), bounded hosted `cap Args` (`cap_args`, `args_count`, `args_copy`, startup exit `126`, strict RFC 3629 UTF-8), and tightened `native_verify` rejecting unknown `__silex_*` symbols.
- **M81 — `v2.3.0` General Availability:** Version bump to `2.3.0`, CI registration (`m78_simd_perf`, `m79_mtls_p256`, `m80_workspace_args`), verified `v2.3.0` `q8_matmul` benchmarks in `docs/BENCHMARKS.md`, zero external `Cargo.lock` drift (`44` external crates), `#![forbid(unsafe_code)]`, and full dual-backend + cross-family `Claude Opus 5.6` audits.

---

## Release 6: `v2.4.0` — Named Workspace Dependencies, Register-Blocked SIMD & SPIFFE Strict mTLS (M82–M85)

- **M82 — Named Workspace-Member Dependencies (`F-023`) & CLI Hygiene (`F-024`):** Explicit `DepSource { Vendor, Workspace }`, flat sibling `[workspace]` closures without vendor duplication, per-edge diamond capability/alias checks, single-read `O_NOFOLLOW` capture & atomic lock writes, closure resource caps (`<= 64` members, `<= 256` edges, `<= 256` `.sx`/member, `<= 16 MiB`), `-p`/`--package` on `inspect` and `verify`, colon-free debug paths (`-g`), and strict `silexc --version --no-cache`.
- **M83 — Register-Blocked Quantized SIMD & `v8bf16`/`v4i32` Inference Primitives:** Portable `v8bf16` (align `2`) and 7 new `bf16x8`/`i32x4` intrinsics, exhaustive `Numeric::store()`/`window_width()`, strictly non-wrapping multi-offset `base + k * c + d` bounds/overflow elision (with evaluation-order guard before RHS exits), 4-column register-blocked `q8_matmul.sx` (`213.72 GOPS` on `128×128×1024`, **1.91×** Clang `-O3`), and `q4_matmul.sx`.
- **M84 — SPIFFE X.509-SVID URI SANs, Strict X.509 EKU Policy & TLS 1.3 Peer Identity Binding:** Primitive URI SAN (`0x86`) under the unified 128-SAN cap, `cRLSign`, `x509_valid_spiffe_id`/`x509_extract_spiffe_id`, `X509EkuPolicy::RequireExplicit` (`x509_verify_step_policy`), `x509_verified_anchor`, `tls_server_init_mtls_strict`, `tls_peer_leaf_sha256`, and multi-CA-safe `tls_peer_spiffe_id` (`0 B` `TlsWireBuf` growth at `108,416 B`).
- **M85 — `v2.4.0` General Availability:** Version bump to `2.4.0`, CI registration (`m82_workspace_deps`, `m83_simd_bf16_blocked`, `m84_spiffe_eku_mtls`), verified `v2.4.0` Q8/Q4/PVH benchmarks in `docs/BENCHMARKS.md`, zero external `Cargo.lock` drift (`44` external crates), `#![forbid(unsafe_code)]`, and full dual-backend + cross-family `Claude Opus 5.6` audits.

---

## Release 7: `v2.5.0` — Vectorized Q4 SIMD, Workspace `fmt` Confinement, Fail-Closed TLS Close & Offline DER CRL (M86–M89)

- **M86 — Vectorized Native Q4 Nibble Unpack, 4-Col `q4_matmul` & `v8bf16` Benchmark:** Exhaustive `IrType::V8I8` (`align 1`), `IrInst::SIMD_UNPACK_Q4X16`, strict same-block verifier & checked 35-ID scalarization, explicit unknown-cast rejection across MLIR/PTX/Cranelift, 4-column register-blocked `q4_matmul.sx` (`104.91 GOPS` on `64×64×1024`, **`6.67×`** over `v2.4.0` and **`14.04×`** Clang `-O3`), and `bf16_matmul.sx` (`4.13 GFLOPS`, bit-exact RNE parity).
- **M87 — `F-025` Workspace `silexc fmt` Explicit `.sx` Files & Confinement Hardening:** Direct formatting for explicit regular `.sx` files (single & mixed batches) and strictly non-member directories inside virtual workspaces, `vendor/` and nested-workspace refusal, trailing-slash symlink normalization in `admission::confined`, removal of post-refusal `canonicalize()` reads, mixed-batch diagnostic preservation, and bounded enumeration caps (`64` depth, `16,384` entries, `4,096` files, `64 MiB` bytes).
- **M88 — Immediate Fail-Closed `std.tls` Close, `tls_peer_anchor_index` & Bounded Offline RFC 5280 DER CRL (`x509_verify_crl`):** Non-destructive `closing` state with immediate peer-accessor fail-closed & `clear_handshake` reset (`0 B` `TlsWireBuf` growth at `108,416 B`), `tls_peer_anchor_index` on both roles, and pure-Silex `x509_verify_crl` (`<= 64 KiB`, `<= 1,024` entries, `<= 16` extensions, mandatory v2 & `nextUpdate`, fail-closed rejection of `2.5.29.27`/`2.5.29.28`/`2.5.29.29`/`2.5.29.31` regardless of critical flag).
- **M89 — `v2.5.0` General Availability:** Version bump to `2.5.0`, CI & release workflow registration (`m86_q4_bf16_simd`, `m87_fmt_workspace`, `m88_crl_tls_close`), verified `v2.5.0` Q4/Q8/BF16/PVH benchmarks in `docs/BENCHMARKS.md`, zero external `Cargo.lock` drift (`44` external crates), `#![forbid(unsafe_code)]`, `1,097` workspace + `24` release dual-backend tests passing, and cross-family `Claude Opus 5.6` pre-teardown audits (`0C / 0H / 0M`).
