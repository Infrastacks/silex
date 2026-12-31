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

---

## Release 8: `v2.6.0` — Portable `bf16` C-ABI, Nested Workspace `fmt`, Authenticated CRL Metadata & Constant-Time/Anti-Dump Gates (M90–M94)

- **M90 — `bf16` Storage C-ABI, Vectorized `SIMD_BF16X8_TO_F32X8`, 4-Col `bf16_matmul` & MLIR Error Propagation:** Portable `uint16_t*` C-ABI for `Slice[bf16]`, `MutSlice[bf16]`, `inout bf16`, and `#[repr(C)]` `bf16`/`[bf16; N]` fields (strictly rejecting by-value `let`/`copy`/`-> bf16` and `@enclave` `bf16` C boundaries with `E0601`), register-only `IrInst::SIMD_BF16X8_TO_F32X8` (`align 2`, memory-space equality check in `verify.rs` + typed 17-ID `scalarize_from`), 4-column register-blocked `bf16_matmul.sx` beating Clang `-O3` with bit-exact RNE parity, and `try_emit_mlir_with_mode` structured error propagation (`E0604` WASM / `E0603` otherwise, zero artifact published on failure).
- **M91 — `F-026` Explicit Nested Virtual Workspace `fmt` & Unified macOS System Alias Hardening:** Permits `silexc fmt` on explicit nested virtual manifests (`<nested>/silex.toml`) strictly outside `vendor/`, outside packages, and canonically disjoint (two-way via `admission::confined`) from all outer workspace members across every ancestor; unifies root-owned macOS `/tmp`, `/var`, `/etc` alias validation across ancestor and leaf positions in `admission::confined` and `format.rs`.
- **M92 — Authenticated CRL Metadata (`cRLNumber`, `thisUpdate`, `nextUpdate`) & Startup Issuer Validator (`std.crypto.x509`):** Adds `X509_MAX_CRL_NUMBER_BYTES = 20`, `X509CrlMetadata`, `X509CrlCheck`, `x509_verify_crl_issuer` (strict v3 CA + `BasicConstraints.cA` + explicit `KeyUsage` `keyCertSign` & `cRLSign` without requiring a leaf cert), `x509_verify_crl_with_meta`, and `x509_crl_number_cmp`, enforcing RFC 5280 §5.2.3 20-byte unsigned `cRLNumber` canonicalization (`!entry` gate, sign-byte strip before cap) with `0 B` `TlsWireBuf` growth (`108,416 B`).
- **M93 — Sandboxed Anti-Dump Startup Hardening, `__silex_ct_*` Branch-Freedom Gate & `silex-refine` Differential Harness:** Adds `setrlimit(RLIMIT_CORE, {0, 0})` (Linux + macOS) and `prctl(PR_SET_DUMPABLE, 0)` (Linux) inside `__silex_sandbox_init` before `confine(p)` with zero seccomp/Seatbelt widening (`sandbox_import` allows `setrlimit`), a non-vacuous machine-code disassembly branch-freedom CI gate for `__silex_ct_eq_u64`/`select_u64`/`eq_bytes` on both host and bare `x86_64`, and a `silex-refine` scaled-loop bounds-elision differential equivalence harness verifying guard retention vs. elision.
- **M94 — `v2.6.0` General Availability:** Version bump to `2.6.0`, zero external `Cargo.lock` drift (`44` external crates), CI & release registration (`m90`–`m93` + macOS `--bin silexc` unit tests), `SECURITY.md` / `docs/SECURITY_ARCHITECTURE.md` / `docs/LANGUAGE_GUIDE.md` (`m51`-verified `v2.1`–`v2.6` tours) / `skills/silex/SKILL.md` / `docs/BENCHMARKS.md` updates, and cross-family `Claude Opus 5.6` pre-teardown audits (`0C / 0H`).

---

## Release 9: `v2.7.0` — Multi-Core Confidential Inference Engine & Frontier Agent-Harness Verification (M95–M99)

Guided by four frontier agent-harness verification principles — **zero-dependency compiler/parser adversarial fuzzing** (*Rattle*), **anti-spec-gaming / vacuous-`requires` detection & mutation-to-fail oracles** (*Bend 2*), **seeded deterministic simulation testing `SILEX_SIM_SEED`** (*Antithesis*), and **strict `<50 ms/fn` decidability & low-token-entropy syntax** (*OxCaml*):

- **M95 — Capability-Gated Read-Only Snapshot Mapping (`MmapRo`) & Linux Seccomp `PROT_EXEC` Hardening:** Linear `MmapRo[Root(p)]` handle (`fs_mmap_ro`, `mmap_as_slice`, `mmap_close`) under existing `cap Fs[ReadOnly, Root(...)]` loading an immutable-after-load private anonymous snapshot (`mmap(PROT_READ|PROT_WRITE)` → `0x7ffff000`-capped chunked `pread` supporting `>= 2 GiB` on macOS → `EINTR`-retried trailing growth probe → `mprotect(PROT_READ)` → unconditional `close(fd)`, `_exit(126)` on unexpected `munmap` failure) with zero `SIGBUS`, preserved `silex-refine` slice immutability, ancestor-preserving MVS loan rules (`E0204`/`E0203`/`E0207`), and Linux seccomp-bpf `PROT_EXEC` denial (`EPERM`).
- **M96 — Zero-Copy Scoped Multi-Core Parallelism (`par_for_chunks`):** MVS-sound lexically scoped fork-join under `cap Thread` sharing immutable `let Slice[T]@host` (including `mmap_as_slice(m)`) and partitioning `inout MutSlice[U]@host` into provably disjoint sub-slices with zero heap `Arc`, full `thread_spawn` worker predicates + zero-sized `U` rejection + DMA taint propagation through `chunk_len`, dedicated 64-worker pool + unified bounded-CAS claim loop + caller/worker `PTHREAD_CANCEL_DISABLE` + `_exit(126)` join failure, and hard `E0606` stack budgets (`<= 1.5 MiB` worker / `thread_spawn` caller, `<= 6 MiB` hosted `main`).
- **M97 — `x86_64` Quantized SIMD Parity (`SSE2` Baseline + `x86-64-v3` AVX2) & Linux `aarch64` `+dotprod`:** Always-on baseline `x86_64` SSE2 `pmaddwd` (PVH-safe), `--cpu-profile=baseline|x86-64-v3|armv8-dotprod` (CLI + `[build] cpu_profile`, cache-keyed, `E0604` on invalid target/mode), strictly baseline startup CPUID+`XGETBV(0)` / Linux `HWCAP_ASIMDDP` guards before `__silex_sandbox_init`, undefined `llvm.*` symbol rejection in `native_verify`, and per-profile `__silex_ct_*` constant-time disassembly checks. (AVX-VNNI / AVX-512 VNNI deferred until LLVM 22+ stabilizes intrinsic signatures.)
- **M98 — Zero-Dep Compiler Fuzzer (*Rattle*), `W0701_VACUOUS_REQUIRES` (*Bend 2*) & `SILEX_SIM_SEED` (*Antithesis*):** Post-parser 128-level depth & checked-arithmetic hardening on 32 MiB scoped threads, child-process-isolated Lane A (400 cases with stage coverage counters) + Lane B (25 dual-backend differential oracle programs), `W0701_VACUOUS_REQUIRES` proved-contradiction warning on an isolated `vacuity_steps` counter + benchmark mutation-to-fail oracles (`verified_slice_parser`, `q8_matmul`, `bf16_matmul`), and 32-seed `SILEX_SIM_SEED` fault-injection across `std.tls` (including exact cert boundaries & mTLS clock pinning), `std.http`, and `std.crypto.x509`.
- **M99 — `v2.7.0` General Availability:** Version bump to `2.7.0`, zero external `Cargo.lock` drift (`44` external crates), integrated `MmapRo` + `par_for_chunks` + `Sandbox` benchmark ([benchmarks/par_q4_matmul/par_q4_matmul.sx](../benchmarks/par_q4_matmul/par_q4_matmul.sx), **`709.93 GOPS`** @ 8T — **6.41×** scaling, **3.38×** Clang `-O3 -pthread`, **3.80×** Rust `-O3` in a `70 KiB` binary), full CI/release registration (`m95`–`m98`), lockstep docs & `skills/silex/SKILL.md`, and cross-family `Claude Opus 5.6` pre-teardown soundness audits (`0C / 0H`).

---

## Release 10: `v2.8.0` — Synchronous GPU Runtime ABI v2, Host-C CUDA Backend (Mock-Verified), PVH Uncached MMIO / `core.virtq` & Sealed `std.tee` Attestation (M100–M104)

- **M100 — Synchronous PTX-Only GPU Runtime ABI v2 & `--emit=ptx` Signature Contract:** Bumps `include/silex_gpu_rt.h` to `SILEX_GPU_RT_ABI_VERSION 2u` (`status 0..18`, `device_ordinal`, `module_load`/`unload`, `kernel_get`, `launch`, `stream_sync`, `buffer_wipe`, `attest`), emits line-anchored `// silex.abi.v2` PTX signatures and deterministic `<stem>.gpu.json` (`ptx_sha256`, no `protection` field) from typed `IrFunction` metadata while rejecting constant `block_x > 1024`, and upgrades `sim.c` to unified generational handles (`UINT32_MAX` permanent retirement, cascading cleanup, block-comment/duplicate-entry rejection, consecutive `arg0..argN`, valid `SIM` launch returning `UNSUPPORTED` with untouched buffers).
- **M101 — Host-C CUDA Driver API Backend (`runtime/silex_gpu_rt_cuda.c`, Mock-Verified):** Opt-in C11 host runtime (`-std=c11 -Wall -Wextra -Werror`, zero CUDA SDK headers, compile-time `#error` + runtime absolute-path check before `dlopen(..., RTLD_NOW|RTLD_LOCAL)`, all 20 required symbols verified, `REAL+CONFIDENTIAL` -> `ATTESTATION_REQUIRED`), strict CUDA context stack discipline, zero-init allocations, mandatory synchronous wipe before `cuMemFree_v2`, uniform poison-and-quarantine on any drain/sync/wipe/pop/context-fatal error, and deterministic mock-`libcuda` CI verification on macOS and Linux.
- **M102 — PVH Uncached MMIO Windows, `--boot-dma-shared`, Exhaustive `mmio_*` / `pio_*` & Linear `core.virtq`:** Repeatable `--boot-mmio` multi-level PDPT/PD/PT `PCD|PWT|NX` mappings + guard-paged `--boot-dma-shared` with exact non-refined `main` admission (preserving the `12,288 B` default PVH image and `EFER.NXE`), exhaustive `mmio_{read,write}_{u8,u16,u32,u64}` + freestanding `x86_64` `pio_{in,out}_{u8,u16,u32}` intrinsics, linear const-generic `Virtq[const Q]` in `core.virtq`, and QEMU-verified [examples/freestanding_virtio/main.sx](../examples/freestanding_virtio/main.sx).
- **M103 — Pure-Silex `core.tee` Parsers, Sealed `std.tee` SEV-SNP P-384 Verifier & Arena Visibility Hardening:** Freestanding-safe `core.tee` (`UnverifiedSevSnpReport` v2/v3, `UnverifiedTdxTdReport`, parse-only `UnverifiedTdxQuote` v4), sealed `std.tee` `VerifiedSevSnpIdentity` verified via P-384 `ecdsa_p384_verify_der` over `raw[0..672]` against a caller-pinned VCEK, and compiler-level `silex-typeck` `zero_valid` rejection (`E0225`) of foreign private fields and private struct type names in `arena_alloc_slice`.
- **M104 — `v2.8.0` General Availability:** Version bump to `2.8.0`, zero external `Cargo.lock` drift (`44` external crates), full CI/release registration (`m100`–`m103` across Linux + macOS), lockstep docs & `skills/silex/SKILL.md`, and cross-family `Claude Opus 5.6 --effort high` pre-teardown soundness audits (`0C / 0H`).

---

## Release 11: `v2.9.0` — Offline TEE Chain Verification, `dma_*_pod` Privacy, SPIR-V Metadata, Attest-Only NVML Bridge & Freestanding TEE Intrinsics (M105–M109)

- **M105 — AMD & Intel Offline Chain Verification and DMA POD Privacy:** `verify_sev_snp_report_with_chain` verifies the AMD Milan/Genoa ARK→ASK→VCEK chain (RSA-4096-PSS-SHA384) against a caller-pinned ARK with an optional ASK CRL. `verify_tdx_quote_v4` verifies Intel DCAP TDX Quote v4 through the PCK chain to a caller-pinned Intel root, with QE policy checks and an optional PCK CRL, and returns a sealed `VerifiedTdxIdentity`. `dma_read_pod` and `dma_write_pod` reject foreign private types and fields (`E0308_PRIVATE_FIELD`), extending the `E0225` arena rule from M103.
- **M106 — SPIR-V Kernel Metadata & Attest-Only NVML Bridge:** `--emit=spv` writes a deterministic `<stem>.spv.gpu.json` (`schema_version: 2`, `format: "spirv-mlir"`, `mlir_sha256`). The opt-in `SILEX_NVML_PATH` build of `runtime/silex_gpu_rt_cuda.c` serializes NVML Confidential Computing evidence as an `"SXGA"` v1 envelope. It is verified against mock libraries only and permits no operation except attestation.
- **M107 — Freestanding `x86_64` TEE Intrinsics:** `tee_vmgexit`, `tee_pvalidate` and leaf-allowlisted `tee_tdcall` under `cap Unsafe`, restricted to `x86_64-unknown-none-elf --release` and checked by disassembly, not on TEE hardware.
- **M108 — `SXGA` v1 Parser & Labeled TEE Fuzz Gate:** Freestanding-safe `core.tee::parse_gpu_evidence_v1` with strict framing, plus the seeded `m108_tee_evidence_fuzz` gate (350 labeled cases) with field-digest parity between Cranelift and LLVM.
- **M109 — `v2.9.0` General Availability:** Version bump to `2.9.0`, zero external `Cargo.lock` drift (`44` external crates), CI/release registration of `m105`–`m108`, and documentation and `skills/silex/SKILL.md` parity.

---

## Release 12: `v2.10.0` — Hopper SPDM Verification, IGVM SEV-SNP Boot, AMD Turin, Intel Dual-CRL & Signed-Policy Fuzzing (M110–M114)

- **M110 — NVIDIA Hopper SPDM 1.1 GPU Verifier:** `core.tee::parse_spdm_measurement_report_v1` checks framing only and returns an `UnverifiedSpdmMeasurementReport`. `std.tee::verify_gpu_evidence_v1` returns a sealed `VerifiedGpuIdentity`. The verifier checks a P-384 certificate chain of up to five certificates against a caller-pinned root, optional root and identity-CA CRLs, both nonces, the FWID and issuer-key binding in leaf extension `2.23.133.5.4.1`, the SPDM signature and the expected measurement-record digest. The device ordinal remains unverified metadata.
- **M111 — Pure-Rust IGVM v1 SEV-SNP Boot Emitter:** `--boot-format=igvm --boot-tee=sev-snp` writes a deterministic single-VP image with a VMSA, C-bit page tables, strict W^X, a stack guard page, secrets and CPUID pages, and a GHCB MSR termination handler. It rejects MMIO windows, shared DMA and port I/O. Tests inspect the image structure and do not boot it on SEV-SNP hardware.
- **M112a — AMD Turin & Mandatory Intel Dual-CRL:** `verify_sev_snp_report_with_chain_ex` takes an explicit processor generation and supports the Turin VCEK profile (`structVersion=1`, 8-byte `hwID`, FMC SPL and Turin TCB layout). `verify_tdx_quote_v4_with_crls` requires distinct PCK and intermediate CRLs.
- **M112b — `tee_tdcall_rtmr_extend`:** Freestanding `x86_64` intrinsic for `TDG.MR.RTMR.EXTEND` that rejects an index above 3 or a digest length other than 48 bytes before it issues `tdcall`.
- **M113 — Seeded Dual-Backend Fuzz & Signed-Policy Gate:** `SILEX_SIM_SEED` deterministically replays the evidence mutations (Lane 1), the IGVM programs (Lane 3) and the policy choices in Lane 2. OpenSSL randomness makes the Lane 2 signatures and AMD RSA keys differ between runs, so a failing case saves its exact input frame for replay. `m113_v210_fuzz_gate` checks 500 evidence mutations for crashes and identical field hashes on Cranelift and LLVM, a matrix of validly signed single-field policy violations with positive controls, and the structure of eight IGVM programs with seeded section sizes.
- **M114 — `v2.10.0` General Availability:** The release gate covers the version bump, CI/release registration of `m110`–`m113`, zero external `Cargo.lock` drift, documentation and skills parity, and the independent soundness review.

---

## Release 13: `v2.11.0` — NVIDIA Blackwell `DiceTcbInfo`, IGVM v1 Intel TDX Boot, AMD SEV-SNP v5, Offline Signed Intel PCS & `--emit=spv-bin` (M115–M119)

- **M115 — NVIDIA Blackwell 5-Cert `DiceTcbInfo` (`2.23.133.5.4.1.1`) GPU Verifier & `F-028` Delegated `inout` Diagnostic:** `std.tee::verify_blackwell_gpu_evidence_v1 -> Option[VerifiedBlackwellGpuIdentity]` enforces exact 5-cert P-384 chains (`Leaf <- BROM <- Device Identity CA <- Intermediate CA <- Root CA`), full time/path validation including pinned Root CA, mandatory complete direct Root + Intermediate CRLs covering `chain[3]` and `chain[2]` (explicitly documenting BROM/leaf CRL absence), leaf `DiceTcbInfo` `[6]` 1–2 SHA-384 FWIDs (all-zero `fwids[1]`) and `[7]` DICE operational flags, rejecting `.5.4.1`/`.5.4.5`/SPDM 1.2/`NVDAOD` (`55,520 B` stack). `F-028` names offending `inout` parameter(s) on delegated `RootCap` `E0503` diagnostics with local-buffer + return guidance.
- **M116 — Pure-Rust IGVM v1 Intel TDX Private-RAM Guest Boot Emitter:** `--boot-format=igvm --boot-tee=tdx` emits single-vCPU IGVM v1 TDX images (`platform_type = 3`, `shared_gpa_boundary = 1 << 47`, `TdxPolicy = 0x2` `sept_ve_disable`, zero `VP_CONTEXT`/`TD_HOB`/`MEMORY_MAP`, measured BFV reset page `0xFFFF_F000`, low-RAM 32→64 startup checking `TDG.VP.INFO` `VCPU_INDEX == 0`/`GPAW == 48`/`DEBUG == 0`/`SEPT_VE_DISABLE == 1` before touching `RSP`, stack-free AP park + `ReportFatalError` `RCX = 0x1C00`/`R11 = 0x10003` + `cli; jmp $`, zero `hlt`), unified overflow-checked physical intervals, final-op `pio_*` rejection, and byte-identical `12,288 B` PVH and `65,536 B` private SEV-SNP IGVM baselines.
- **M117 — AMD SEV-SNP v5 & Pure-Silex Offline Signed Intel PCS Verifier:** Extends `core.tee::parse_sev_snp_report` and `VerifiedSevSnpIdentity` for SEV-SNP v5 (`0x1F8`/`0x200` mit vectors, v5-only `0x208..0x2A0` zero check, `REPORT_ID_MA` untouched, `43,648 B` stack), adds single-pass `std.json::json_object_get_range`, and ships sealed `VerifiedTdxPcsIdentity` + `verify_tdx_quote_v4_with_pcs` (`81,472 B` stack, single Root CRL covering PCK Intermediate CA + single-attribute CN `Intel SGX TCB Signing`, PCK `1.2.840.113741.1.13.1`, ordered first-match `tcbLevels` across `svn[1] == 0` and `svn[1] > 0`, raw `REPORTBODY` masking, and `tcbEvaluationDataNumber` anti-rollback).
- **M118 — Validated Binary SPIR-V (`--emit=spv-bin`) & ABI v2 CUDA Hardening:** Adds fail-closed `--emit=spv-bin` (`mlir-translate --serialize-spirv` + `spirv-val --target-env vulkan1.2` + SPIR-V 1.5 header check + `<stem>.spv.bin.gpu.json`, mandatory in Linux CI/release workflows) while preserving `SILEX_GPU_RT_ABI_VERSION 2u` and `REAL + CONFIDENTIAL` `ATTESTATION_REQUIRED` compute blocks with full post-attestation, wipe-quarantine, and protection-label regression coverage.
- **M119 — 3-Lane `SILEX_SIM_SEED` Dual-Backend Fuzz Gate & `v2.11.0` General Availability:** `m119_v211_fuzz_gate` (500 Lane 1 mutations + Lane 2 signed policy-violation matrix across Blackwell/SNP v5/Intel PCS + 8 Lane 3 seeded IGVM TDX/SEV-SNP images + pinned baselines), version bump to `2.11.0`, zero external `Cargo.lock` drift (`44` external crates), CI/release registration of `m115`–`m119`, documentation and `skills/silex/SKILL.md` parity, and pre-teardown cross-family audits (`0C / 0H`).

---

## Release 14: `v2.12.0` — Strict Snapshots, Full-Edge GPU CRLs, Vulkan 1.2 Host Runtime & AVX-VNNI-INT8 (M120–M123)

- **M120 — Strict Snapshots & Full-Edge GPU Revocation:** `fs_mmap_ro_strict` checks the owner, link count and mode of the source file and compares its metadata before and after the copy. `std.tee::verify_gpu_evidence_v2` returns a sealed `VerifiedGpuIdentityV2` and requires a current CRL for each issuer edge in `required_edge_mask` (`56,592 B` stack).
- **M121 — SPIR-V ABI Records & Vulkan 1.2 Host Runtime:** `--emit=spv-bin` embeds validated `silex.spv.abi.v2` records. `runtime/silex_gpu_rt_vk.c` loads those modules, checks each launch, and quarantines the device after a failed submission, wait or wipe. The host authenticates the module. Tests use a mock driver.
- **M122 — AVX-VNNI-INT8 Profile:** `--cpu-profile=x86-64-vnni-int8` lowers signed 8-bit and Q4 dot products to `vpdpbssd` behind a baseline CPUID and OSXSAVE guard. Cross-target disassembly checks the instruction.
- **M123 — Seeded Gate & `v2.12.0` General Availability:** `m123_v212_fuzz_gate` covers evidence and snapshot mutations, signed policy violations, Vulkan faults, SPIR-V tampering and VNNI code. The release includes the version bump, CI registration of M120–M123 and documentation parity, with 44 external packages.

---

## Release 15: `v2.13.0` — Confidential CUDA Activation, IGVM Shared Windows & AVX-512 VNNI (M124–M127)

- **M124 — Confidential CUDA Activation:** `silex_gpu_session_activate_confidential` creates a CUDA context only after the linked pure-Silex verifier accepts fresh Hopper or Blackwell evidence (`57,728 B` stack). It checks the device again after creation. Fatal errors and failed wipes quarantine all confidential sessions in the process. Tests use mock CUDA and NVML libraries.
- **M125 — IGVM v1 Shared Windows:** `--boot-mmio` and `--boot-dma-shared` work under IGVM for SEV-SNP and TDX as shared, non-executable mappings. The host controls the initial DMA contents and converts the range before entry. Private images stay byte-identical.
- **M126 — AVX-512 VNNI Profile:** `--cpu-profile=x86-64-avx512-vnni` lowers signed 8-bit and Q4 dot products to EVEX `vpdpbusd` behind a baseline guard that checks CPUID before `XGETBV` and requires XCR0 mask `0xE6`.
- **M127 — Seeded Gate & `v2.13.0` General Availability:** `m127_v213_fuzz_gate` covers verifier parity, activation faults, IGVM page tables, and VNNI semantics, machine code and guard logic. The release includes the version bump, CI registration of M124–M127 and documentation parity, with 44 external packages.

---

## Release 16 — `v2.14.0` shipped (M128–M131)

- **M128** shipped `fs_read_enclave_strict` with descriptor checks and volatile clearing.
- **M129** shipped guest PSC and MapGPA conversion for IGVM DMA windows and fail-closed `#VC` and `#VE` handlers.
- **M130** shipped eight capability-gated TDX MMIO intrinsics for freestanding x86-64.
- **M131** shipped the three-lane seeded release gate, CI and release parity, version update, CLI help and documentation.

## Release 17 — `v2.15.0` shipped (M132–M135)

- **M132** shipped eight capability-gated SEV-SNP MMIO intrinsics and a linker-owned GHCB page.
- **M133** shipped the TDX Quote v5 parser and the sealed verifier for TD 1.0 and TD 1.5 quotes.
- **M134** shipped `--boot-vcpus=<1..64>` for IGVM images with a one-shot BSP claim and parked APs.
- **M135** shipped the three-lane seeded release gate with named mutants, CI and release parity, version update, CLI help and documentation.

## Release 18 — `v2.16.0` shipped (M136–M139)

- **M136** shipped `tee_smp_run`, which runs a worker on every vCPU of an SEV-SNP or TDX IGVM guest and waits for all of them.
- **M137** shipped a guarded GHCB page for each vCPU and SEV-SNP MMIO from `tee_smp_run` workers.
- **M138** shipped verification of TD 1.5 quotes whose launch and current SVNs name different TDX module versions.
- **M139** shipped the three-lane seeded release gate with 13 named mutants, CI and release parity, version update, CLI help and documentation.

## Release 19 — `v2.17.0` shipped (M140–M143)

- **M140** shipped `tee_tdx_get_report`, which requests a local TDX report in a freestanding guest.
- **M141** shipped `tee_snp_guest_request` and the linear `SnpGuestChannel`, which seals SEV-SNP report requests and opens the responses.
- **M142** shipped `verify_tdx_quote_v5_with_pcs_ex` with an opt-in `TD_RELAUNCH_ADVISED` result and a separate identity type.
- **M143** shipped the three-lane seeded release gate with 15 named mutants, CI and release parity, version update and documentation.

## Release 20 — `v2.18.0` shipped (M144–M147)

- **M144** shipped `tee_snp_take_vmpck`, which moves a VMPCK from the SEV-SNP secrets page into `@enclave` memory and wipes the source.
- **M145** shipped `tee_snp_extended_guest_request`, `parse_snp_cert_table`, VLEK report requests and `verify_sev_snp_report_with_vlek_chain`.
- **M146** shipped `tee_tdx_get_quote` and the `core.tee` functions for its header.
- **M147** shipped the three-lane seeded release gate with 125 named mutants in 16 groups, mandatory MLIR lowering checks, CI and release parity, version update and documentation.

## Release 21 — `v2.19.0` shipped (M148–M151)

- **M148** shipped AES-256-GCM and ChaCha20-Poly1305 with `@enclave` plaintext, and pure predicates for their length limits.
- **M149** shipped SEV-SNP derived keys on `SnpGuestChannel`, and the rejection of an all-zero VMPCK.
- **M150** shipped stricter checks of SEV-SNP report flags and chip IDs, Blackwell `DiceTcbInfo` masks and the SPDM opaque version.
- **M151** shipped the three-lane seeded release gate with 138 named mutants in 8 groups, stack calibration and ceilings on three targets, CI and release parity, version update and documentation.

## Release 22 — `v2.20.0` shipped (M152–M155)

- **M152** shipped wiped SHA-256, SHA-384 and SHA-512 for `@enclave` data, HMAC and HKDF with `@enclave` messages, and AES-128-GCM with `@enclave` plaintext. HMAC limits each input to 64 MiB (`HKDF_MAX_INPUT_BYTES`) and has no limit on the total. Only HKDF-Expand also limits the total work of a call to 64 MiB of compression blocks (1,048,576 for SHA-256 or 524,288 for SHA-384).
- **M153** shipped two sealed SEV-SNP verifiers that take the host's certificate table, with a caller-pinned ARK and a mandatory CRL.
- **M154** shipped strict TLS clients that require an explicit `serverAuth` usage, and accessors for the SPIFFE ID and the leaf certificate of the server.
- **M155** shipped the three-lane seeded release gate with 78 named mutants in 8 groups, 17 new stack ceilings, CI and release parity, version update and documentation.

## Release 23 — `v2.21.0` shipped (M156–M159)

- **M156** added enclave HKDF-Expand-Label and `SXSB` v1 sealed storage.
- **M157** added URI-SAN-only SPIFFE server verification for X.509 and TLS clients.
- **M158a and M158b** added deterministic P-384 signing and TLS 1.3 scheme `0x0503`.
- **M159** added the seeded three-lane release gate with 53 named mutants on both backends, exact stack budgets, image checks and release lists.

## Release 24 — `v2.22.0` shipped (M160–M163)

- **M160** added ALPN with server preference and required negotiation.
- **M161a and M161b** added offline DER OCSP verification and TLS server leaf stapling.
- **M162** added `psk_dhe_ke` resumption without early data and immediate post-call wipes of moved linear enclave arguments.
- **M163** added three mutation lanes, local OpenSSL interoperability tests, 70 stack boundaries and checks for all nine pinned boot images.

This closes the remaining non-hardware TLS 1.3 roadmap items. The bounded profile still excludes 0-RTT, HelloRetryRequest and post-handshake client authentication.

## Future releases

Physical SEV-SNP, TDX and GPU tests require suitable hardware. Local tests and image checks cannot establish machine-code timing or hardware execution.

- **Report verification inside one guest:** The full SEV-SNP certificate chain check in a single freestanding IGVM image. Tests now split it, because of the instruction limit of the interpreter and the stack of the guest.
- **SEV-SNP key messages after version 1:** Later `MSG_KEY_REQ` and `MSG_KEY_RSP` versions, after a test with physical firmware.

- **Physical silicon CI:** KVM AMD SEV-SNP and Intel TDX boot tests, NVIDIA H100/B200 CUDA, NVML and Vulkan tests, and execution on AVX-VNNI-INT8 and AVX-512 VNNI CPUs.
- **AMD Turin VLEK:** Verification of VLEK reports for Turin, after AMD publishes its certificate profile.
- **Interrupt-driven TDX `GetQuote`:** Completion by event notification. Guests now poll with a limit.
- **Device fault emulation:** Recovery from arbitrary trapping loads and stores remains out of scope for the fatal handlers.
- **Extended TD 1.5 body:** The 885-byte quote body (`body_type = 4`), after its layout is confirmed against Intel DCAP.
- **Blackwell multi-FWID evidence and SPDM 1.2:** `MultiTcbInfo` (`2.23.133.5.4.5`), SPDM 1.2 with the VCA transcript, and `NVDAOD` opaque v2, after checks against real hardware captures.
- **Newer AMD reports:** SEV-SNP report v4 and v6, and AMD Venice.
