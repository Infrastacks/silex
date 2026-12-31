# Silex language specification v2.22.0

## v2.22 Implementation Parity Matrix

The compiler and all ten Cargo workspace packages share version `2.22.0`. The CLI and JSON diagnostics report this version. The JSON schemas remain at version 1. This matrix defines the implemented scope. Later design sketches can contain future syntax. See [GETTING_STARTED.md](GETTING_STARTED.md), [LANGUAGE_GUIDE.md](LANGUAGE_GUIDE.md), [CLI_AND_DIAGNOSTICS.md](CLI_AND_DIAGNOSTICS.md), [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md), and [measured benchmarks](BENCHMARKS.md).

| Area | Implemented in silexc | Deferred or limited |
|---|---|---|
| Ownership and authority | Mutable value semantics, linear consumption, explicit parameter modes, bounded arenas, scoped capabilities and trusted FFI checks | General allocator, OS and network libraries |
| Proofs | Bounded integer and bit-vector refinements, compile-time evaluation and dedicated `ct_*` operations | Arbitrary predicates and general compile-time execution |
| Types and parsing (M16) | Type and const parameters, static trait bounds on functions, module coherence, bounded monomorphization, C layouts, parser depth and AST height guards | Dynamic dispatch, implicit receivers and generic C exports |
| Targets (M17) | Target-sized integers and pointers, static stack budgets, hosted Cranelift dev and LLVM/MLIR release builds for Apple Arm64, Linux Arm64 and Linux x86-64 | Release-only bare metal includes RV32IMAC, Thumb v7EM hard-float, `x86_64-unknown-none-elf` and `aarch64-unknown-none-elf`. Static stack defaults are 4096 bytes on 32-bit targets and 16384 bytes on 64-bit bare metal. No board execution. |
| Embedded core (M18) | Capability-free `FixedVec`, `SpscRing`, endian codecs, `core.codec`, `core.ring`, `core.dma_ring`, `Hasher` and SHA-256 with NIST test vectors | Cross-context endpoint transfer |
| Packages and tools (M19) | Offline flat vendor graph, explicit `silexc lock`, required `--locked` for dependencies, transitive capability checks, standalone `silex-fmt` crate and JSON formatter errors | Remote registries and downloads |
| Memory and devices (M20) | Host, enclave, DMA and GPU flow checks, ordered host atomics, MMIO, explicit DMA copies, checked volatile DMA words and fences | No hardware isolation or board support |
| GPU (M20, M100, M101, M118, M121, M124) | Kernel checks, PTX (`// silex.abi.v2` + `.gpu.json`), SPIR-V-MLIR (`--emit=spv` + `.spv.gpu.json`), validated binary SPIR-V (`--emit=spv-bin` requiring `mlir-translate` + `spirv-val --target-env vulkan1.2` + SPIR-V 1.5 header check + embedded `silex.spv.abi.v2` records + `.spv.bin.gpu.json`), workgroup simulation, synchronous [host ABI v2](../include/silex_gpu_rt.h), and opt-in mock-verified host-C backends for PTX (`runtime/silex_gpu_rt_cuda.c`, CUDA/NVML) and SPIR-V (`runtime/silex_gpu_rt_vk.c`, Vulkan 1.2) | No physical-GPU CI testing. `REAL+CONFIDENTIAL` compute needs an opt-in CUDA build and a successful `silex_gpu_session_activate_confidential`. Otherwise it returns `ATTESTATION_REQUIRED`, even after `silex_gpu_attest` |
| Static traits (M21) | Struct and enum bounds, associated constants such as `H::DIGEST_LEN` and default trait methods | No vtables or implicit receivers |
| Scoped storage (M22) | `@scoped` structs, typed `arena_alloc_slice` and arena-backed `SliceVec` | Views cannot outlive their storage |
| WebAssembly (M23, M28) | Release builds for `wasm32-unknown-unknown` and `wasm32-wasip1`, final module import and export checks, 4,096-byte default stack budget | Zero imports on wasm32-unknown-unknown. Only authorized Clock, Rng and Fs calls on wasm32-wasip1 |
| Compiler reports (M24, M97, M98, M122, M126) | `inspect --json` schema 1 reports target layout, `cpu_profile` (`baseline` \| `x86-64-v3` \| `x86-64-vnni-int8` \| `x86-64-avx512-vnni` \| `armv8-dotprod`), types, traits, functions and stack estimates; `check`/`build --diag=json` emit `W0701_VACUOUS_REQUIRES` on proved contradictory `requires` clauses; SARIF 2.1.0 uses UTF-16 columns | Unknown frame and call chain sizes are null; `--emit=obj`/`lib` under non-baseline `--cpu-profile` carry no startup guard and require a compatible host CPU |
| Systems benchmarks (M25) | Native framed codec and state root. Hosted Linux CI verifies the ELF32 RISC-V object and strict WASM execution | No RV32 board execution |
| Native verification (M26) | Automatic ELF32, ELF64 and ARM64 Mach-O checks for objects and archives before publication | Does not verify a downstream linked executable |
| Function contracts (M27) | Call-site proofs, return proofs and slice bounds check elimination | No general theorem proving |
| Workloads (M29) | Contracted TLV parser and WASI entropy digest. CI covers five native profiles and two WebAssembly targets | Host timings only. Hosted results pending |
| Contracts (M30) | Scalar fields, entry values and proofs on early exits | See M47 for range contracts |
| Channels and DMA (M31) | Host channel endpoints and volatile atomic status words | Use structured threads for endpoint transfer |
| WASI streams (M32) | Bounded descriptor reads and writes | Raw descriptors are limited to stdio |
| Methods (M33) | Inherent methods with type and const parameters, explicit receivers and static dispatch | No vtables |
| Loop proofs (M34) | Entry and preservation checks for `while` and `for` | No function termination proof |
| Device rings (M35) | Volatile POD slots, atomic cursors and device fences | Coherent or uncached memory only |
| Specialization (M36) | Method type and const arguments, `core.codec` and `core.ring` | Bounded instantiation |
| Local checks (M37) | Opt-in cache of clean passes | No stored proofs or artifacts |
| Loop descent (M38) | Strict unsigned descent at each back edge | Restricted measure grammar |
| CPU atomics (M39) | Volatile fetch-add, compare-and-swap and separated SPSC headers | Coherent CPU memory only |
| WASI files (M40) | Linear handles and checked relative paths | Host enforces preopen confinement |
| Static methods and debug data (M41, M58) | Generic trait declarations and native DWARF line tables, types and variables | Optimization can remove values |
| Static traits (M42) | Associated types and generic default bodies | See M57 for closed dispatch and chains |
| Direct recursion (M43) | Checked `decreases` and inspection results | No mutual recursion proofs |
| DMA and WASI (M44) | Multiple producers with one consumer and exact preopen names | Coherent CPU memory and host-enforced confinement |
| Native builds (M45) | Opt-in release object reuse | No proof or archive reuse |
| Associated type bounds (M46) | `T: Trait[Item = U]` constrains the selected implementation | See M57 for projection chains |
| Range contracts (M47) | `(forall i in lo..hi: P)` in contracts and loop invariants | One `@host` view, no nesting |
| WASI handles (M48) | Linear `WasiFd[Root("/in")]` retains its root across calls | The launcher enforces directory isolation |
| Candidate checks (M49) | Offline dependency digest, tracked file checks and schema tests | Local checks only |
| Hardening and assoc-type bounds (M50) | Linux CI disassembler fix, tool-hash sidecar fast-path, `type Item: Bound;` declaration bounds | See M57 for marker bounds and method calls |
| Large-codebase types (M57) | Projection chains, direct calls, `Copy` and closed `dyn` dispatch | Up to 16 projections and 64 members |
| Structured concurrency (M63) | Scoped threads, host SPSC transfer and enclave atomics | Hosted executables for threads |
| Embedded standard library (M64, M70–M72, M76, M79, M84, M88, M92) | Fixed collections, byte streams, bounded JSON, deterministic CBOR, streaming HTTP/1.1 & SSE, pure-Silex `std.crypto.*` (`sha256_wipe`/`sha384_wipe`/`sha512_wipe`, `x509_parse_cert`, SPIFFE URI SANs, `X509EkuPolicy`, offline RFC 5280 DER CRL `x509_verify_crl`/`x509_verify_crl_with_meta`/`x509_verify_crl_issuer`/`X509CrlMetadata`/`x509_crl_number_cmp`), and sans-I/O RFC 8446 TLS 1.3 (`tls_client_init_pinned`, P-256/P-384 signing, SPIFFE server identity, mTLS, `tls_server_init_mtls_strict`, `tls_peer_leaf_sha256`, `tls_peer_spiffe_id`, `tls_peer_anchor_index`, immediate fail-closed `tls_close`) | Caller storage and no ambient authority |
| Floating-point & portable SIMD (M74, M78, M83, M86, M90) | `f32`/`f64`, storage-only `f16`/`bf16` (with portable `uint16_t*` C-ABI for `Slice[bf16]`/`MutSlice[bf16]`/`inout bf16`/`#[repr(C)]` fields; `let`/`copy`/`-> bf16` and `@enclave` `bf16` C params rejected with `E0601`), `v4f32`/`v8f32`/`v8f16`/`v8bf16`/`v16i8`/`v4i32`, zero-`libm` deterministic activations, unfused `simd_mul_add_*`, `simd_dot_i8x16`/`simd_dot_q4x16`, `simd_dot_acc_*` (register-only `V8I8` + `SIMD_UNPACK_Q4X16`), `simd_load`/`store_bf16x8`, register-only `SIMD_BF16X8_TO_F32X8`, `simd_f32x8_to_bf16x8`, `simd_load`/`store`/`add_i32x4`, strictly non-wrapping scaled-loop bounds/overflow elision, NaN-safe refinements, DMA SIMD taint, enclave temp wiping | `riscv32imac` and `thumbv7em` `f64`/math and unsupported SPIR-V packed `v8bf16`/`v4i32` ops reject upfront with `E0604` |
| GPU `@gpu_shared` & race checking (M75) | Workgroup `@gpu_shared` SRAM (`E0238`, entry/exit zeroing), `gpu_barrier()`, `gpu_warp_shuffle_xor_f32`, `gpu_mma_f16_f32`, IR divergence analysis (`E0237`), static race checking (`E0219`), lockstep `--gpu=sim` race detection | Driver/runtime must clear residual SRAM on hardware fault or host cancellation |
| Freestanding micro-VM & TEE boot harness (M76, M102, M111, M116, M125, M129, M130, M132, M134, M136, M137) | Pure-Rust ELF64 PVH/Multiboot2 image builder (`--boot-format=pvh\|multiboot2`, `E0609`) with 4 KiB hardware `W^X` paging, stack guard page, and optional uncached MMIO/DMA windows, plus pure-Rust IGVM v1 guest emitters for SEV-SNP (`--boot-format=igvm --boot-tee=sev-snp`, C-bit 51 W^X paging, GHCB MSR zero-`hlt` termination stub, 4 KiB SEV-SNP VMSA at `0xFFFFFFFFF000`) and Intel TDX (`--boot-tee=tdx`), both with one BSP, up to 63 APs (`--boot-vcpus=<1..64>`), `tee_smp_run` work dispatch to all vCPUs, optional shared MMIO/DMA windows, guest `PSC`/`MapGPA` conversion of the DMA window and fatal `#VC`/`#VE` handlers. Eight `tee_tdx_mmio_*` and eight `tee_snp_mmio_*` intrinsics request trapping MMIO from a TDX or SEV-SNP guest. Each SEV-SNP vCPU uses its own guarded GHCB page | `x86_64-unknown-none-elf` `--freestanding --release --emit=exe` only; IGVM rejects `pio_*` with `E0604`. IGVM DMA memory has untrusted, host-controlled initial contents. APs run only `tee_smp_run` workers, and the host can stop any vCPU. Interrupt and exception handlers must not use the GHCB. No live KVM SEV-SNP or TDX boot |
| Guest attestation requests (M140, M141, M144–M146) | `tee_tdx_get_report` requests a local `TDREPORT_STRUCT` in a TDX guest. `tee_snp_guest_request` sends one SEV-SNP guest message. The linear `std.tee::SnpGuestChannel` seals report requests and opens responses with AES-256-GCM. `tee_snp_take_vmpck` moves a VMPCK out of the secrets page. `tee_snp_extended_guest_request` also returns certificates, which `core.tee::parse_snp_cert_table` locates. `tee_tdx_get_quote` submits a TDX `GetQuote` request | `x86_64-unknown-none-elf` `--freestanding --release` only for the five intrinsics. Only the boot vCPU can call the three new intrinsics and `tee_snp_guest_request`. No interrupt-driven `GetQuote` completion. No test on physical hardware |
| SEV-SNP VLEK reports (M145) | `snp_channel_seal_report_request_ex` with `SNP_KEY_SEL_VLEK`, and the sealed `std.tee::verify_sev_snp_report_with_vlek_chain` with a mandatory ASVK CRL and an exact `csp_id` | Milan and Genoa only. Turin is rejected until AMD publishes its VLEK profile. The caller supplies the ARK, the CRL and the time |
| Enclave cryptography (M148, M152) | AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 with `@enclave` plaintext, streaming and one-shot SHA-256, SHA-384 and SHA-512 of `@enclave` data, and HMAC and HKDF-Expand with `@enclave` messages, with length limits, and output clearing on failure for AEAD, HMAC and HKDF | Running time depends on the data length. HMAC and HKDF take at most 64 MiB in each input. Only HKDF-Expand also limits the total of one call, to 64 MiB of compression blocks |
| SEV-SNP certificate tables (M153) | `std.tee::verify_sev_snp_report_with_cert_table` and `verify_sev_snp_report_with_vlek_cert_table` with a caller-pinned ARK and a mandatory CRL | The selected leaf (VCEK or VLEK) and its issuer (ASK or ASVK) must be DER of 1 to 8,192 bytes. The contents of all other entries are ignored. No VLEK for Turin. Not run as one guest image, and not tested on physical hardware |
| Strict TLS clients (M154) | `tls_client_init_pinned_strict`, `tls_client_init_mtls_strict`, `tls_server_peer_spiffe_id`, `tls_server_peer_leaf_der` and `tls_server_peer_leaf_sha256` | The server certificate also needs a matching DNS name or IP address. The caller checks the CRL of the leaf |
| TLS 1.3 (M160–M162) | ALPN, offline OCSP, leaf stapling and PSK with fresh X25519 | No online fetch, PSK-only exchange or early data |
| Sealed storage (M156) | Enclave HKDF-Expand-Label and authenticated `SXSB` v1 blobs | The caller provides stable private buffers, fresh entropy and rollback protection |
| SPIFFE server authentication (M157) | Strict X.509 and TLS clients accept a URI SAN without DNS or IP identity | One URI, one to four CA anchors, no SNI. The caller selects the revocation policy |
| P-384 signing (M158a, M158b) | RFC 6979 with SHA-384 and TLS 1.3 scheme `0x0503` | Requires a 48-byte scalar and a target-specific machine-code review for timing claims |
| SEV-SNP derived keys (M149) | `snp_channel_seal_key_request` and `snp_channel_open_key_response` for message version 1, with a required policy and measurement | Not tested with AMD firmware. No rollback protection. |
| Intel TDX Quote v5 (M133, M138, M142) | `core.tee::parse_tdx_quote_v5` and the sealed `std.tee::verify_tdx_quote_v5_with_pcs` for TD 1.0 (584-byte) and TD 1.5 (648-byte) bodies, with signed Intel PCS collateral, checks on both TCB SVNs, updates to a newer TDX module version, a service TD policy, an anti-downgrade option and an opt-in `TD_RELAUNCH_ADVISED` result (`verify_tdx_quote_v5_with_pcs_ex`) | Rejects `body_type = 4`, migratable TDs, module downgrades and, by default, an `OutOfDate` launch module (`TD_RELAUNCH_ADVISED`). The caller supplies current collateral, the root and the time |

### Virtual workspaces (M80, M82, M91)

A virtual `silex.toml` contains only `[workspace]` with one `members` array of 1 through 64 strings. Resolve each clean relative directory against the canonical root. Do not search parent directories for members. Reject empty components, absolute paths, drive prefixes, backslashes, `.`, `..`, `*`, `?` and vendor paths. Canonical directories must be distinct, inside the workspace and outside vendor trees. Each must have a regular local `silex.toml` with a package name. Reject symlinks along workspace/member/manifest/lock/source paths and duplicate names under ASCII case folding. Nested virtual workspaces are rejected on directory traversal, under `vendor/`, inside packages, or overlapping any outer workspace member; since v2.6.0 (M91), passing an explicit nested virtual workspace manifest (`<nested>/silex.toml`) to `silexc fmt` is permitted when it lies strictly outside `vendor/`, outside packages, and canonically disjoint (two-way via `admission::confined`) from every outer workspace member across all ancestors.

Validate all members and declared dependency edges before dispatch. A workspace graph or structural error gives `E0513` and leaves all locks unchanged. A member may declare sibling workspace dependencies with `[dependencies.<name>] workspace = true` (where `<name>` equals the target member's `[package].name` and is a valid module identifier). Workspace closures remain flat (the selected member lists every dependency in its closure), capability and alias narrowing are verified on every directed edge in diamond graphs, workspace dependency targets cannot declare `vendor/` dependencies or root-only tables (`[config]`, `[policy_aliases]`, `[gpu]`, `[[ffi_imports]]`), and closure capture is capped at `<= 64` members, `<= 256` directed edges, `<= 256` regular `.sx` files per member, and `<= 16 MiB` total captured bytes. Members with `workspace = true` dependencies must be invoked through the virtual workspace root (direct invocation gives `E0513`) and lock their full resolved closure (`vendor/...` and `workspace:<rel-path>` entries) in `<member>/silex.lock`.

Pass the workspace directory or manifest to `check`, `test`, `lock`, `fmt`, `inspect`, or `verify --manifest`. The compiler sorts members by package name. Use `-p <name>` or `--package <name>` for one exact name. Workspace `build`, `inspect`, `verify --manifest`, and `--diag=sarif` require `-p`. Unknown names, a missing selection, and use of a virtual manifest for a single file give `E0513`. With `--diag=json`, each member produces one line with the usual JSON object and an additional `member` field containing the package name.

### Embedded modules (M64)

The compiler reserves `core` and `std` without regard to case. Both use the core package policy. Application and dependency modules can import either library. Core modules can import only core modules. Standard modules can import both. Import cycles are invalid. Embedded declarations, contracts and bodies cannot use OS handles, C interfaces, `MmioRegion`, `mmio_*` calls or `gpu_launch`. An embedded module has no ambient capabilities. Only a top-level function in `std.*` can borrow a capability as a `let d: cap Declassify` parameter. It can call `declassify(value, d)` only with that parameter. The spelling `let _: cap Declassify` requires a token without binding a name. Each calling package must have the manifest grant and pass the token. The embedded package gets no grant.

- `arena_alloc_slice[T]` constructs zero-filled elements. All fields must be accessible from the calling module, including fields inside arrays and instantiated generic structs. A module can allocate its own private-field structs if they meet the other arena element requirements.
- `std.collections` provides a byte arena, a circular deque and a fixed map. Assign a distinct ID to each arena. Arena, mark and slice fields are private. Use read-only functions such as `byte_arena_offset`, `byte_arena_gen` and `arena_slice_len` to inspect them. A successful reset invalidates **all** earlier marks and slices from that arena, including those before the reset offset. A failed reset preserves the generation and offset.
- `std.io` uses caller buffers. Frame lengths are unsigned 32-bit big-endian values. An incomplete frame reports the additional bytes needed for its prefix or payload.
- `std.json` checks UTF-8, escape and surrogate pairs, number syntax, unique decoded keys and the end of the document. The default limits are 65,536 bytes, 32 nested containers, 256 active keys across open ancestor objects (`max_members <= 256`), and a `1,048,576`-scalar duplicate-key comparison budget (`JSON_MAX_DUP_SCAN_BYTES`). `json_validate_with_limit` and `json_cursor_new` take a byte limit and a member limit. A member limit above 256 is invalid. On 32-bit/wasm32 targets, pass `--max-stack-bytes=8192` when calling `std.json` validators.
- `std.cbor` accepts at most 32 nested containers. It requires shortest encodings, definite lengths and strictly increasing encoded keys in bytewise lexicographic order. Tags, floats and simple values other than false, true and null are invalid.
- `std.http` accepts up to 32 headers, 4,096 bytes per line before CRLF and 65,536 bytes per head including CRLF. A request needs one `Host` with a registered name or bracketed IPv6 address and an optional decimal port from 0 to 65535. Empty ports and IPvFuture literals are invalid. Request targets cannot contain a literal `#`.

#### Cryptography and certificate verification (M71)

The eight `std.crypto.*` modules use caller buffers and fixed local storage. They have no OS handles or ambient authority. Lengths are public protocol parameters. Keep key bytes in `@enclave` storage. The caller must wipe borrowed keys and returned secrets with `secure_zero` when it retires them.

- `hash` supplies SHA-256, SHA-384 and SHA-512. Use `sha256_init()`, `sha256_update(inout state, bytes)`, `sha256_clone(state)` and `sha256_finalize(state)` for a transcript. Finalization preserves the state. The other hashes use the same naming rule. The one-shot functions return fixed byte arrays.
- `hkdf` supports HMAC, extract, expand and TLS 1.3 expand-label with SHA-256 or SHA-384. The last argument is `let d: cap Declassify`. Silex treats enclave slice lengths as confidential, so the functions release only the length-check result. Outputs stay in the enclave. HMAC, HKDF and X25519 clear the output buffer on length errors. Expand accepts at most 255 digest blocks. Since `v2.20.0`, all HMAC and HKDF functions also have the limits below. Pass a label of 1–249 bytes without the `tls13 ` prefix and at most 255 context bytes.
- `aead` supplies AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305. Use a unique 12-byte nonce per key, a 16-byte tag and equal input and output lengths. Open authenticates before writing any plaintext. Failure leaves the destination unchanged. The six `_enclave` functions below clear it instead.
- `x25519` rejects and clears an all-zero shared result. `ed25519` signs with a 32-byte seed. Public verification requires canonical encodings and a nonidentity prime-order public key. `ecdsa` verifies uncompressed P-256/SHA-256 and P-384/SHA-384 keys with DER signatures. `rsa` accepts 2048, 3072 and 4096 bits and odd 32-bit exponents of at least 65537. PSS uses the same hash for MGF1 and a digest-length salt. Use PKCS#1 v1.5 only for certificate signatures.
- `x509_verify_chain(chain, lengths, anchors, anchor_lengths, host, ip, now_utc_secs)` in `x509` checks a leaf-first DER chain against caller-pinned DER anchors. Each length array must cover its buffer exactly. The chain limit is four certificates and 24,576 bytes. Each certificate or anchor is at most 8,192 bytes. The caller controls the anchor count. Pass ASCII DNS bytes with `ip = false`, or 4 or 16 network-order bytes with `ip = true`. Only SAN identities match. The verifier rejects unsupported SAN forms, name constraints, duplicate extensions and unknown critical extensions. It checks the supplied time, issuer names, signatures and CA constraints, including the selected anchor. The verifier stops at the first valid pin and ignores later certificates. A pinned leaf must match exactly. A v3 issuer pin needs CA evidence from BasicConstraints or KeyUsage. A pin can have a legacy serial or self-signature algorithm. DNS targets cannot end in an all-digit label. The root can be sent or omitted. On success, `X509LeafKey` identifies the key type and the SPKI and key ranges in `chain`. The RSA key range contains DER RSAPublicKey. Other ranges contain raw Ed25519 or SEC1 public keys.
- For incremental verification, create a fresh `X509ChainVerifier` with `x509_verify_init()`. Call `x509_verify_step(inout state, chain, lengths, anchors, anchor_lengths, host, ip, now_utc_secs)` with the same immutable inputs on every call. Each call checks at most one signature. Repeat on `X509Step::Continue`. Stop on `X509Step::Verified(key)` or `X509Step::Err(error)`.

#### Hashes of enclave data (M152)

`std.crypto.hash` has these functions for SHA-256. The functions for SHA-384 and SHA-512 have the same form, with a digest of 48 and 64 bytes.

```text
sha256_enclave_init() -> Sha256State@enclave
sha256_enclave_update(inout st: Sha256State@enclave, let input: Slice[u8]@enclave) -> bool@enclave
sha256_enclave_finalize(let original: Sha256State@enclave) -> [u8; 32]@enclave
sha256_enclave_clone(let st: Sha256State@enclave) -> Sha256State@enclave
sha256_enclave_wipe(inout st: Sha256State@enclave)
sha256_enclave(let input: Slice[u8]@enclave) -> [u8; 32]@enclave
```

- No function needs a capability. The state, the digest and the result of `update` stay in `@enclave` memory. To release one, use `declassify`.
- `update` returns `false` and keeps the state if the total exceeds `SHA256_ENCLAVE_MAX_BYTES` (2^61 − 1) or, for SHA-384 and SHA-512, `SHA512_ENCLAVE_MAX_BYTES` (2^64 − 1). It never wraps the counter. The one-shot functions trap instead.
- `finalize` does not change the state of the caller. It adds the padding without `update`, so a message of exactly the largest size gets the correct digest.
- `finalize` and the one-shot functions wipe their own copies. Wipe your state with `sha256_enclave_wipe` and your digest with `secure_zero`.
- No branch depends on the data, but the running time depends on its length. If the length is secret, always hash the same number of bytes.

`core.hash::sha256_enclave` is a different function. It is a minimal version for freestanding code that does not wipe its state and has a wrapping counter. The two give the same digest for every input up to `SHA256_ENCLAVE_MAX_BYTES`.

#### HMAC and HKDF of enclave data (M152)

```text
hmac_sha256_enclave(let key: Slice[u8]@enclave, let msg: Slice[u8]@enclave, inout out: MutSlice[u8]@enclave, let d: cap Declassify) -> bool
hkdf_expand_sha256_enclave(let prk: Slice[u8]@enclave, let info: Slice[u8]@enclave, inout okm: MutSlice[u8]@enclave, let d: cap Declassify) -> bool
hkdf_sha256_input_ok(copy key_len: usize@enclave, copy data_len: usize@enclave, copy info_len: usize@enclave) -> bool@enclave
hkdf_expand_work_ok(copy hash_len: usize@enclave, copy prk_len: usize@enclave, copy info_len: usize@enclave, copy okm_len: usize@enclave) -> bool@enclave
```

`hmac_sha384_enclave`, `hkdf_expand_sha384_enclave` and `hkdf_sha384_input_ok` have the same parameters. They differ from the older functions only in the space of `msg` and `info`.

- Each input of HMAC and HKDF has at most `HKDF_MAX_INPUT_BYTES` (67,108,864). HMAC checks each input separately and has no limit on the total.
- Only HKDF-Expand has a limit on the total work. One call compresses at most 64 MiB: 1,048,576 blocks of 64 bytes for SHA-256, or 524,288 blocks of 128 bytes for SHA-384. `hkdf_expand_work_ok` counts every inner and outer hash, and each hash of a long key.
- The exact limit for one SHA-256 block (`prk_len = 32`, `okm_len = 32`): `info_len = 67_108_662` passes, and `info_len = 67_108_663` fails.
- `cap Declassify` releases only the result of the length checks and of the call. On a failure, the function clears the complete output and returns `false`. An empty `okm` with valid inputs succeeds.

#### Authenticated encryption of enclave data (M148, M152)

```text
aes256_gcm_open_enclave(let key: Slice[u8]@enclave, let nonce: Slice[u8], let aad: Slice[u8], let ciphertext: Slice[u8], let tag: Slice[u8], inout plaintext: MutSlice[u8]@enclave, let d: cap Declassify) -> bool
aes256_gcm_seal_enclave(let key: Slice[u8]@enclave, let nonce: Slice[u8], let aad: Slice[u8], let plaintext: Slice[u8]@enclave, inout ciphertext: MutSlice[u8], inout tag: MutSlice[u8], let d: cap Declassify) -> bool
aead_gcm_bounds_ok(copy ct_len: u64, copy aad_len: u64) -> bool
aead_chacha_bounds_ok(copy ct_len: u64, copy aad_len: u64) -> bool
aead_block_len_ok(copy len: usize) -> bool
```

`aes128_gcm_open_enclave` and `aes128_gcm_seal_enclave` (M152), and `chacha20_poly1305_open_enclave` and `chacha20_poly1305_seal_enclave`, have the same parameters as the AES-256-GCM functions. The key has 16 bytes for AES-128-GCM and 32 for the others, the nonce 12 and the tag 16. The plaintext and the ciphertext have equal lengths.

- `open` checks the tag in constant time before it decrypts. On every failure it clears the complete `plaintext` slice, also if that slice has the wrong length.
- `seal` clears the complete `ciphertext` and `tag` slices if an argument is invalid. Never use a nonce twice with one key. The functions cannot detect that.
- `cap Declassify` releases the length checks, the result of the tag check, the ciphertext and the tag. The functions release no key stream or plaintext byte. The length of the text is public through the ciphertext.
- `plaintext` for `seal` can also be `@host` memory. `@dma_shared` memory gives `E0414`, a `@host` output for `open` and an `@enclave` output for `seal` give `E0401`, an `@enclave` ciphertext or tag for `open` gives `E0412`, and a missing capability gives `E0502`.

| Predicate | Largest `ct_len` | Largest `aad_len` |
|---|---:|---:|
| `aead_gcm_bounds_ok` | 68,719,476,704 | 2,305,843,009,213,693,951 |
| `aead_chacha_bounds_ok` | 274,877,906,880 | 2,305,843,009,213,693,951 |

`aead_block_len_ok` is true if `len` is at most `usize::MAX - 63`, so that the block count cannot overflow. The six functions call these predicates before they read the text or the associated data. Each call chain uses at most 8,192 bytes of stack.

#### Enclave labels and sealed storage (M156)

`std.crypto.hkdf` provides `hkdf_expand_label_sha256_enclave` and `hkdf_expand_label_sha384_enclave`. Pass `(secret, label, context, inout okm, d)` with all four byte slices in `@enclave` and `d: cap Declassify`. The secret must contain at least one digest. The caller supplies 1–249 label bytes and 0–255 context bytes. The function adds `tls13 `. The output limit is 8,160 or 12,240 bytes respectively. As in the public-label variants, `okm.len == 0` succeeds for valid inputs. The usual HKDF input and work limits apply. Failure clears the output. The function wipes its temporary label buffer.

`core.tee` needs no capability. `encode_sealed_blob_header_v1(alg, salt, nonce, tag, inout out)` writes a 56-byte header. `parse_sealed_blob_header_v1(blob)` returns `Option[UnverifiedSealedBlobHeaderV1]`. The fields are untrusted until open succeeds. Integer fields use little-endian byte order.

| Byte range | Required value |
|---|---|
| 0–3 | ASCII `SXSB` |
| 4–5, 6–7, 8–11 | Version 1, algorithm 1, flags 0 |
| 12–27 | 16-byte salt with at least one nonzero byte |
| 28–39, 40–55 | 12-byte nonce and 16-byte tag |
| 56 onward | Ciphertext, at most 64 MiB |

Use `std.tee` with a nonzero 32-byte enclave root key and 1–4,096 bytes of application binding data. `tee_seal_enclave_blob_v1(root_key, salt, nonce, binding_aad, plaintext, inout out_blob, inout out_len, d)` takes enclave plaintext. `tee_open_enclave_blob_v1(root_key, binding_aad, blob, inout out_plaintext, inout out_len, d)` writes enclave plaintext. Both require `cap Declassify`. They clear unused output on success and the entire output on failure. Failure sets the length to zero.

Algorithm 1 uses HKDF-SHA256 and AES-256-GCM. The 80 authenticated bytes are the first 40 header bytes, the little-endian 64-bit binding length and SHA-256 of the binding. HKDF uses the header salt and root key. Its info is `silex.tee.sealed.v1`, one zero byte and those 80 bytes. It derives a 32-byte encryption key.

Keep every buffer stable for the entire call. In a guest, keep the blob, output blob, binding, salt and nonce in private memory. Copy the untrusted blob from shared memory **once** before open. Parse and authenticate that same private copy. After successful seal, copy only `out_blob[..out_len]` to shared memory **once**.

Hosted callers must use `rng_fill` with `cap Rng` for fresh salt and nonce on each seal. Abort on RNG failure. Freestanding guests must never repeat a salt and nonce pair for a root key, even after restart or snapshot rollback. Do not use constants or untrusted host values. Without private hardware entropy or an authenticated source that never repeats, do not seal with a deterministic root key. Open cannot detect replay of a valid old blob. Bind a trusted external counter or equivalent state to prevent rollback.

#### P-256 and P-384 signing and certificate inspection (M79, M158a)

For P-256, use a 32-byte big-endian private scalar in `Slice[u8]@enclave`. Both functions check the range 1 through n − 1. They use fixed-length arithmetic, complete projective addition and fixed-exponent inversion. They clear the caller's output on failure. The caller retains the private key.

- `ecdsa_p256_public_key(privkey, inout out_sec1, d)` requires exactly 65 bytes. It releases the uncompressed SEC1 public key.
- `ecdsa_p256_sign_rfc6979(privkey, digest32, inout out_der, inout out_len, d)` takes a public 32-byte SHA-256 digest. Supply at least 72 output bytes. It uses [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979#section-3.2) HMAC-SHA256 with the reduced digest and permits up to 32 retries. It releases the original signature pair without low-S conversion. Use only the first `out_len` bytes. Failure sets this length to zero.
- `ecdsa_p384_public_key(privkey, inout out_sec1, d)` takes a 48-byte big-endian enclave scalar in the same range for P-384 and requires exactly 97 output bytes.
- `ecdsa_p384_sign_rfc6979(privkey, digest48, inout out_der, inout out_len, d)` takes the same key and a 48-byte SHA-384 digest. Supply at least 104 bytes for DER. RFC 6979 uses HMAC-SHA384 and the reduced digest. Failure clears the output and sets the length to zero.

The fixed-width operations and IR checks do not prove constant-time machine code. Obtain an independent machine-code review for P-256 and P-384 on each target before making that claim.

All four functions return a boolean. Only the result and validity or retry flags leave enclave storage. Use `sha384_wipe(inout st)` to clear a SHA-384 transcript. Initialize the state again before use.

`x509_parse_cert(der)` returns an `X509UnverifiedCert`. Its `not_before_utc` and `not_after_utc` fields are signed Unix seconds. UTCTime covers 1950 through 2049. GeneralizedTime covers 2050 through 9999. Invalid dates and reversed intervals fail. `x509_cert_valid_at(cert, now_utc_secs)` includes both endpoints and checks time only. `x509_signature_algorithm(der)` reads the outer signature algorithm as a TLS scheme number for local certificate selection. `x509_local_signature_algorithm(der, last)` checks local certificate structure and returns zero for a self-issued final certificate. These inspection functions do not establish trust.

In v2.3.0, enforcement of the SAN limit in `x509_verify_chain` and `X509ChainVerifier` became a breaking hardening change. All three paths (parse, chain verification and incremental verification) enforce `X509_MAX_SANS = 128` per certificate. Each encoded GeneralName counts, including repeated names. Entry 129 and duplicate SAN extensions fail. Since v2.4.0 (M84), primitive URI SANs (`0x86`, non-empty printable ASCII `0x21..=0x7E`) are parsed and counted under the same 128-SAN cap (server host/IP verification still matches only `dNSName` and `iPAddress`; other unsupported GeneralName tags such as `0xA4`/`0xA6` give `X509Error::Unsupported`).

`x509_verify_step_purpose` and `x509_verify_step_policy(inout state, chain, lengths, anchors, anchor_lengths, purpose, eku_policy, host, ip, now_utc_secs)` use the same one-signature limit as `x509_verify_step`. Keep the purpose and `X509EkuPolicy` (`Default` or `RequireExplicit`) fixed across steps (`X509Error::Path` on switch). Under `RequireExplicit`, the leaf (including a directly pinned self-signed leaf) must carry an explicit `ExtendedKeyUsage` extension with `id-kp-serverAuth` (`Server`) or `id-kp-clientAuth` (`Client`); absent EKU or `anyExtendedKeyUsage` fails with `X509Error::Usage`. `x509_verified_anchor(state)` returns the 1-based anchor index (`1..=4`, or `0` if unverified or verified by anchor 5+). For SPIFFE X.509-SVID leaves, `x509_valid_spiffe_id` and standalone leaf parser `x509_extract_spiffe_id` enforce `spiffe://<trust-domain>/<path>` (`X509_MAX_SPIFFE_ID_BYTES = 2048`, `X509_MAX_SPIFFE_TRUST_DOMAIN_BYTES = 255`), non-empty workload path, single URI SAN, leaf key-usage profile (`!cA`, `!keyCertSign`, `!cRLSign`, `digitalSignature`), and exact trust-domain match (returning `Ok(false)` when a valid non-SPIFFE leaf has zero URI SANs).

Since v2.5.0 (M88) and v2.6.0 (M92), `std.crypto.x509` provides bounded offline RFC 5280 v2 DER CRL verification (`X509_MAX_CRL_BYTES = 65536`, `X509_MAX_CRL_ENTRIES = 1024`, `X509_MAX_CRL_EXTENSIONS = 16`, `X509_MAX_CRL_NUMBER_BYTES = 20`) through `x509_verify_crl`, `x509_verify_crl_with_meta`, `x509_verify_crl_issuer`, and `x509_crl_number_cmp`. All three verification functions verify the CRL signature before returning `Ok` and validate `cRLNumber` (`2.5.29.20`, CRL-level only, non-critical, canonical unsigned 1..=20-octet magnitude after stripping any required DER sign-padding zero, right-aligned big-endian in `X509CrlMetadata.crl_number`, `0` valid with length `1`), `this_update_utc` / `next_update_utc` (`i64` UTC seconds across `1950–9999`), and `entry_count` while failing closed on `2.5.29.27`/`2.5.29.28`, entry `2.5.29.29`, critical/duplicate extensions, and (for leaf functions) leaf `2.5.29.31`. `x509_verify_crl_issuer` validates a v3 CA (`BasicConstraints.cA = true` + explicit `KeyUsage` with `keyCertSign` and `cRLSign`) and CRL at startup/reload without a leaf certificate. `Ok` proves only a valid signature by the supplied issuer within `[thisUpdate, nextUpdate]`: callers MUST independently authorize `issuer_der` (by pin or validated chain), persist `(has_crl_number, crl_number)` atomically per issuer and scope across restarts, treat `has_crl_number == false` as absent (never zero), deny present-to-absent downgrades, and keep runtime leaf checks mandatory.

#### Linear enclave arguments (M162)

When a call consumes an indirect linear `@enclave` value with `sink`, the caller emits `VolatileZeroize` for the moved-out argument storage immediately after the call returns. This applies to nested linear values and generic instantiations. Earlier copied bindings are wiped at scope or function exit. A copyable argument remains usable. Use after a linear move gives `E0302`. This IR rule gives no machine-code timing guarantee.

#### TLS 1.3 client and server (M72, M79)

`std.tls` implements a bounded [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) profile. The caller owns the transport, clock, random source and declassification capability. The module does no I/O. Both roles require TLS 1.3 and an X25519 key share. The server accepts at most 32 ClientHello extensions. It ignores unknown extensions and rejects duplicates and early data. They support AES-128-GCM/SHA-256, AES-256-GCM/SHA-384 and ChaCha20-Poly1305/SHA-256. The client verifies Ed25519, P-256/SHA-256, P-384/SHA-384 and RSA-PSS with SHA-256 or SHA-384. Only certificate signatures can use RSA PKCS#1 v1.5. Both roles can sign with Ed25519, P-256 or P-384. This profile excludes HelloRetryRequest, post-handshake client authentication and early data.

**ALPN (M160).** Call `tls_set_alpn` once after initialization, before input or output. Supply one to eight distinct protocols, each with a one-byte length and 1–64 bytes of data. The local list including lengths fits in 128 bytes. The server selects its first match. Disjoint lists or a missing required offer cause plaintext alert 120. The client rejects an unsolicited selection with 110, an unoffered selection with 47 and a missing required selection with 120. `tls_alpn_protocol` requires an open session and sufficient output space. Failure clears the output and length. The identity digest survives entry into OPEN. Local or peer close revokes session access.

**Offline OCSP (M161a).** Pass leaf DER, authenticated direct issuer DER, response DER and trusted UTC seconds to `x509_verify_ocsp` or `x509_verify_ocsp_with_meta`. The latter also returns producedAt, thisUpdate, nextUpdate and a delegated-responder flag. Authenticate the chain separately. The limits are 4,096 response bytes, 16 SingleResponses and 16 extensions per list. Exactly one CertID must match. Use SHA-256 or SHA-384 and byName. SHA-1 and byKey are unsupported. A noncritical leaf CRL distribution point (2.5.29.31) is permitted. OCSP uses GeneralizedTime even before 2050. Require thisUpdate ≤ now ≤ nextUpdate and producedAt ≤ now. Reject unknown status. A valid revoked response returns `Revoked`.

Verify the response signature. A direct issuer with KeyUsage must permit digitalSignature. A delegated signer must be a directly issued, valid non-CA signing certificate with digitalSignature, explicit OCSPSigning and a noncritical ocsp-nocheck NULL. No network request occurs.

**Stapling (M161b).** Before the first poll, a client can call `tls_client_request_ocsp_staple`. A server can supply a staple with `tls_server_step_with_ocsp` or `tls_server_step_mtls_with_ocsp`. Reject unsolicited, non-leaf and client-certificate staples with 110. After chain verification, phase `VERIFY_OCSP` (9) checks a supplied or required staple before CertificateVerify. Validate the offset first and the length against the remaining message bytes. For positive verified depth, the issuer is chain element 1. At depth zero use the verified one-based pin index. A direct leaf pin cannot serve as its own issuer. Missing required or invalid status gives 113. Revocation gives 44. Only an open client with a successful check reports `tls_server_ocsp_verified`.

**Resumption (M162).** Use only `psk_dhe_ke` with fresh X25519. Mode vectors `0101`, `020100` and `020001` permit DHE. `0100` alone does not. The PSK extension (0x0029) must come last in ClientHello. Reject an unsolicited ServerHello selection with 110 before EXCHANGE. Reject early_data (0x002a) in ClientHello with 47 and in EncryptedExtensions with 110. No 0-RTT data is allowed. An ineligible ticket allows a full handshake. For an eligible ticket, a failed constant-time binder comparison aborts with 51. The PSK enters the exchange key schedule. The server hashes the current client Finished before it derives the resumption master secret. Pending mTLS identity is inaccessible until that Finished verifies.

Use `tls_read_with_ticket` with a linear `TlsResumptionTicket@enclave`. A client skips capture on resumed, mTLS or required-staple sessions. Capture cannot extend the authentication deadline. It is limited by the verified peer leaf expiry, seven days and the ticket lifetime. A late ticket cannot replace a saved ticket. The two resumed strict initializers consume the ticket even on failure. A SPIFFE mask change or excluded anchor fails. Preserve the exact ALPN result, including absence. A required staple request immediately after resumed initialization fails. Use a full handshake for fresh status. Drop any unused ticket. A wipe clears contents and leaves the linear owner responsible for disposal.

Use the resumable server polls with a nonzero 32-byte enclave ticket encryption key (TEK). Issue at most four tickets after a full handshake with peer DHE support. Lifetime is 1–604,800 seconds. Each issue consumes 16 fresh bytes. The first 12 form the AES-256-GCM nonce and the last four form ticket_age_add. Never reuse a nonce under a TEK across processes, restarts or replicas. Rotate the TEK before any possible reuse and when trust or service policy changes. Retire old keys securely. Changing the TEK invalidates old tickets. The distinct one-byte TLS ticket_nonce values 0–3 derive separate PSKs.

| SXT1 ticket field | Bytes |
|---|---:|
| ASCII `SXT1` | 4 |
| GCM nonce | 12 |
| Ciphertext | 174 |
| Authentication tag | 16 |
| Total | 206 |

The additional authenticated data is the 19-byte ASCII string `SILEX-TLS13-TICKET1` followed by the 32-byte policy identity (`id_pin`). It binds the ordered mTLS CA bundle. The encrypted fields include the suite, issue time, deadline, lifetime, age adjustment, policy flags, verified anchor, ALPN, peer leaf hash and PSK. A resumed mTLS server can read the authenticated leaf hash and anchor index only while open.

**Connection state.** Create one `var w = tls_wire();` and one `var s: TlsSecrets@enclave = tls_secrets();` per connection. Keep them paired and pass them by `inout`. The `linear struct TlsSecrets` owns both traffic keys and their sequence counters. Do not restore an old wire buffer. Call `tls_secrets_wipe(inout s)` before `tls_secrets_drop(sink s)` if dropping a live connection early (before `Closed` or `Failed`), and call `tls_secrets_drop(sink s)` exactly once on every exit to consume the linear value. Fill a fresh `[u8; 64]@enclave` with `rng_fill_enclave`. Check the fill result first. Call `tls_client_init(inout w, inout s, inout entropy, d)` or `tls_server_init` with the same arguments. Initialization rejects either all-zero half and clears the input on every path. The first half supplies the public random. The second supplies the private scalar. Keep the signing seed in separate enclave storage and wipe it when retired.

Poll one handshake function with unchanged inputs. Each poll performs at most one X25519 operation, one M71 verifier step, or one CertificateVerify signature operation. An M71 step can validate keys and check one chain signature.

- `tls_client_step(inout w, inout s, anchors, anchor_lengths, host, ip, now_utc_secs, d)` uses the M71 identity and trust rules. Hold the UTC sample and all trust inputs fixed for the handshake.
- `tls_server_step(inout w, inout s, chain, lengths, seed, d)` takes concatenated leaf-first DER, the corresponding lengths and a matching 32-byte enclave seed. Use at most four certificates of up to 8,192 bytes each and 24,576 bytes in total.

Use `tls_server_init_with_kind(inout w, inout s, inout entropy, sign_kind, d)` to select `TlsSignKeyKind::Ed25519`, `TlsSignKeyKind::EcdsaP256` or `TlsSignKeyKind::EcdsaP384`. The original initializer selects Ed25519. For the first two kinds, pass the matching 32-byte seed or scalar to `tls_server_step`. Extension 13 selects the CertificateVerify scheme. P-256 signs SHA-256 of the role-specific [CertificateVerify input](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.3), even for a SHA-384 transcript. Ed25519 signs that input directly.

M158b adds `TlsSignKeyKind::EcdsaP384` (scheme `0x0503`). It signs the SHA-384 digest of the CertificateVerify input for either transcript hash. Pass the 48-byte scalar to `tls_server_step_with_key(inout w, inout s, cert_chain, cert_lengths, server_privkey, d)`. This poll also accepts the two 32-byte key kinds. Legacy `tls_server_step` rejects P-384 on the first poll. External exhaustive `match` statements without a wildcard must add the new variant.

For mutual TLS use the matching pair of calls for each role.

| Role | Initialize once | Poll until completion |
|---|---|---|
| Server | `tls_server_init_mtls(inout w, inout s, inout entropy, sign_kind, client_anchors, client_anchor_lengths, now_utc_secs, d)` | `tls_server_step_mtls(inout w, inout s, server_chain, server_lengths, server_key, client_anchors, client_anchor_lengths, now_utc_secs, d)` |
| Client | `tls_client_init_mtls(inout w, inout s, inout entropy, client_sign_kind, server_anchors, server_anchor_lengths, host, ip, now_utc_secs, d)` | `tls_client_step_mtls(inout w, inout s, server_anchors, server_anchor_lengths, host, ip, now_utc_secs, client_chain, client_lengths, client_key, d)` |

Pass each local chain as leaf-first DER and each local key as an enclave slice of 48 bytes for P-384 or 32 bytes otherwise. The wire buffer stores only the peer chain. Keep all inputs fixed. The mTLS initializers pin the role, mode, signing scheme, trust inputs and time with SHA-256. The client also pins the target. `tls_client_init_pinned` pins server trust at initialization. The legacy client pins it on the first poll. A mode or pin mismatch gives `TlsError::State`.

The server sends CertificateRequest after EncryptedExtensions with an empty context. Both peers save the application-key transcript immediately after Server Finished. A requested client sends Certificate, CertificateVerify and Finished. A legacy client or a client without a compatible scheme sends an empty Certificate and omits CertificateVerify. Malformed local client DER or invalid certificate lengths cause a local error. The client excludes a self-issued last certificate from the signature scheme check. The mTLS server rejects an empty list with `TlsError::CertificateRequired` and alert 116. It verifies the chain for Client purpose, then verifies CertificateVerify and Finished before it opens the connection.

Call `tls_peer_leaf_der(w, inout out, inout out_len)` or `tls_peer_leaf_sha256(w, inout out)` on an open, unclosed mTLS server to inspect the authenticated client leaf (`false` after failure, the first `tls_close`, or `tls_wire_wipe`; server-side mTLS only). Call `tls_peer_anchor_index(w)` on either an authenticated mTLS server or TLS client to obtain the 1-based verifying anchor index (`1..=4`) within the immutable trust bundle configured for that handshake (`0` when unauthenticated, closing, closed, failed, or verified by anchor 5+). Use `tls_server_init_mtls_strict(...)` to enforce `X509EkuPolicy::RequireExplicit` (domain-separated in the SHA-256 pin) and `tls_peer_spiffe_id(w, expected_trust_domain, allowed_anchor_mask, inout out, inout out_len)` to extract a trust-domain-bound SPIFFE X.509-SVID (`Err(X509Error::Path)` when unauthenticated/closing/closed/wiped, `Err(X509Error::Untrusted)` if the verifying anchor index `1..=4` is not permitted by `allowed_anchor_mask`, `Ok(false)` for authenticated non-SPIFFE peers with zero URI SANs). The application must authorize this identity.

A TLS client can require an explicit `serverAuth` usage and read the identity of the server (M154):

```text
tls_client_init_pinned_strict(inout w, inout s, inout entropy, anchors, anchor_lengths, host, ip, now_utc_secs, d) -> TlsStep
tls_client_init_mtls_strict(inout w, inout s, inout entropy, client_sign_kind, server_anchors, server_anchor_lengths, host, ip, now_utc_secs, d) -> TlsStep
tls_server_peer_spiffe_id(let w: TlsWireBuf, let expected_trust_domain: Slice[u8], copy allowed_anchor_mask: u8, inout out: MutSlice[u8], inout out_len: usize) -> Result[bool, X509Error]
tls_server_peer_leaf_der(let w: TlsWireBuf, inout out: MutSlice[u8], inout out_len: usize) -> bool
tls_server_peer_leaf_sha256(let w: TlsWireBuf, inout out: [u8; 32]) -> bool
```

- The strict initializers have the parameters of `tls_client_init_pinned` and `tls_client_init_mtls`. They reject a server leaf without an extended key usage, or with `anyExtendedKeyUsage`. The mode is part of the SHA-256 commitment to the verification inputs, so the four combinations of mutual TLS and strict usage have different commitments.
- The three accessors work only on a client with an open connection. They fail on a server, before `Connected`, after an error or `tls_wire_wipe`, immediately after the first local `tls_close`, and once the client processes an authenticated `close_notify` alert from the peer. On a failure, `out_len` is 0 and the 32 digest bytes are zero.
- `tls_server_peer_spiffe_id` also needs a strict client. Its results are those of `tls_peer_spiffe_id`: `Ok(true)` with an ID, `Ok(false)` without a URI SAN, `Err(X509Error::Path)` without an authenticated strict connection, and `Err(X509Error::Untrusted)` if `allowed_anchor_mask` does not permit the anchor.
- The M154 initializers still require a DNS name or IP address that matches `host`. Use M157 for URI-only identity.
- Without a verified staple, the caller must check revocation. If a pinned anchor signed the leaf directly, get the anchor with `tls_peer_anchor_index`, export the leaf with `tls_server_peer_leaf_der`, and call `x509_verify_crl_with_meta` with the CRL of that anchor. Exchange data only if the status is `Good`. If an intermediate CA signed the leaf, use the certificate and the CRL of that intermediate. The accessor exports only the leaf.

[The client can finish before the server accepts its certificate](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.4). Client `Connected` confirms the server Finished only. Continue to call `tls_read`. A subsequent fatal alert, including certificate_required, ends the connection with `Failed`. The client does not echo the alert. Do not infer server acceptance from a local write.

**SPIFFE server identity (M157).** Use `x509_valid_trust_domain` to check 1–255 lowercase ASCII letters, digits, dots, underscores or hyphens. `x509_verify_chain_server_spiffe` and `x509_verify_step_server_spiffe` require exactly one URI SAN with a valid `spiffe://` ID. The domain must match byte for byte. Empty `expected_workload_path` authorizes the entire domain. Otherwise supply the complete path including the leading slash. DNS and IP SANs cannot substitute for the URI.

The leaf must have explicit `serverAuth` EKU, no `anyExtendedKeyUsage`, and KeyUsage `digitalSignature`. It cannot be a CA or have certificate or CRL signing rights. This profile accepts non-critical KeyUsage, a deviation from profiles that require it to be critical. Supply 1–4 anchors. The selected anchor must be a v3 CA with `keyCertSign`. A directly pinned bare leaf fails.

| Client | Initialize | Poll |
|---|---|---|
| Server authentication | `tls_client_init_spiffe_strict` | `tls_client_step_spiffe` |
| Mutual authentication | `tls_client_init_mtls_spiffe_strict` | `tls_client_step_mtls_spiffe` |

Keep anchors, lengths, domain, path, allowed anchor mask and time fixed. The SHA-256 commitment separates modes 6 and 7 from modes 0–3. The client sends no SNI and rejects unsolicited `server_name` in EncryptedExtensions. Bit zero of the mask selects the first anchor. A disallowed anchor causes fatal alert 48 before the client sends its certificate. The `tls_server_peer_*` accessors clear output on failure and lose access immediately on local close, even with pending output.

After failure, drain the sealed alert with `tls_sent`. The wire buffer stays failed. `tls_wire_wipe(inout w)` discards any pending alert, clears the transcripts, identity, pins and record buffers, and returns the wire to its uninitialized state. Initialize it again before use. Wipe and drop the separate secrets as described above.

| `TlsStep` | Caller action |
|---|---|
| `Continue` | Schedule another poll. Check for pending output first. |
| `NeedInput` | Call `tls_feed(inout w, bytes)`. Advance by the returned count. Keep any remainder for the next record. |
| `NeedOutput` | Write `w.tx_record[w.tx_start..w.tx_end]`. Call `tls_sent(inout w, n)` with the actual count. A false result indicates an invalid count. On would-block, keep the same bytes and offsets. |
| `Connected` | Start application I/O. Each role must verify the peer Finished first. |
| `Data(n)` | A read delivered or a write accepted exactly `n` bytes. Drain accepted writes before submitting more data. |
| `PeerClosed` | Stop reading. Finish local writes and send the local close alert. |
| `Closed` or `Failed(error)` | Drain any remaining sealed alert and stop. The module has cleared the secrets. Drain the alert before you initialize the connection again. |

Use `tls_read(inout w, inout s, inout out, d)` with a 16,384-byte destination. Authentication failure leaves it unchanged. Use `tls_write(inout w, inout s, data, d)` for one fragment of up to 16,384 bytes. A write that returns `NeedOutput` accepted no new bytes. The inner plaintext, including the content type and padding, can contain at most 16,385 bytes. The 16-byte tag brings the encrypted payload limit to 16,401 bytes. The handshake limit is 32,768 bytes including the header. The module permits four compatibility CCS records in the handshake window, four new session tickets, eight key updates per direction and sixteen consecutive empty application records.

Call `tls_key_update(inout w, inout s, request, d)` with an empty output queue. Set `request` to ask the peer to rotate too. During application I/O call `tls_flush(inout w, inout s, d)` after draining output to service pending replies. Each direction has an independent counter and key. At 2²⁴ minus 64 records, a write queues a key update before more data. The hard limit is 2²⁴ records per key. The M71 AEAD functions take a public nonce. The traffic secret and key stay in enclave storage.

Call `tls_close(inout w, inout s, d)` to begin closing. On the first call — even when application output is still queued (`tx_end != 0`) — `std.tls` marks the wire as closing, cancels any pending KeyUpdate reply, and immediately fails closed all peer-identity accessors (`tls_peer_leaf_sha256`, `tls_peer_leaf_der`, `tls_peer_spiffe_id`, `tls_peer_anchor_index` and the three `tls_server_peer_*` functions). While closing, `tls_write`, `tls_key_update`, `tls_client_step*`, and `tls_server_step*` return a non-destructive `TlsStep::Failed(TlsError::State)` without corrupting queued output or wiping traffic keys (traffic keys stay live until close completes or `tls_secrets_wipe`/`tls_secrets_drop` runs). If output was queued when `tls_close` returned `NeedOutput`, drain the queued bytes with `tls_sent` and call `tls_close(inout w, inout s, d)` **again** to seal and queue `close_notify`, then drain it and continue calling `tls_read` until the peer closes. On transport EOF, pass all received records through the state machine first, then call `tls_eof(inout w, inout s, d)`. A missing authenticated `close_notify` gives `TlsError::UnexpectedEof`, including EOF inside a record.

#### HTTP framing and parsing

All parsers reject folded lines, whitespace before a colon, duplicate framing fields and the combination of `Content-Length` and `Transfer-Encoding`. The only accepted transfer coding is lowercase `chunked` after trimming spaces and horizontal tabs. Status codes 1xx, 204 and 304 forbid both fields.

`http_parse_request_head` and `http_parse_response_head` return `HttpHeadResult`. A complete head gives the body offset in `header_end`. Use `http_head_find_header` on the original buffer. A request without framing has no body; `CONNECT` requests are rejected fail-closed. A response without framing normally ends at connection close; a `101` response ends HTTP/1.1 framing. A HEAD response has no body even with a framing field. The response parser rejects `HttpRequestMethod::Connect`. Buffered parsers and writers reject chunked and close-delimited bodies. The response writer emits one matching length when required. This field counts toward the header limit.

`http_parse_request`, `http_parse_response` and `http_parse_head_response` return `HttpResult`. Retry `Incomplete` with the original bytes and more input. Reject `Invalid`. For `Complete(HttpMessage)`, advance by `consumed` bytes and keep any subsequent bytes. The HEAD parser checks the declared length against the same limit and records it in `content_length`, but consumes only the headers.

The request `method` and `target` are byte ranges in the original buffer. Both ranges are empty for responses. Only the first `header_count` entries of `headers` are valid. Each entry gives the start, colon and exclusive end offsets of a header. Use `http_find_header(buffer, message, name)` with the unchanged buffer to get the first ASCII case-insensitive match. Check for duplicates separately when a field must be unique.

The chunk decoder accepts one to eight hex digits per size and checks the cumulative body limit. It rejects extensions. Nonempty trailers require explicit opt-in and must meet the header count and line limits. Framing and routing fields are forbidden. A completed or failed decoder consumes no further input. The SSE parser checks UTF-8 across calls and limits each line and the combined event data. Errors are terminal.

#### JSON traversal

A `JsonCursor` stores offsets and container state. Pass the same unchanged bytes to each operation. A length mismatch or invalid traversal returns `JsonError::Invalid`. Consume or skip each value before requesting another. Key ranges include both quotes. `json_key_eq` compares decoded scalars with raw UTF-8. A failed string decode leaves the cursor at the value. Writer overflow or invalid UTF-8 sets `off` past the buffer and prevents further writes.

### Loop proofs

A `while` loop or a concrete non-kernel `fn` can specify `decreases (<expr>)`. The measure must be a pure unsigned host scalar of the form `x` or `hi - lo`. A failed descent proof gives `E0707_DECREASES_DESCENT`.

For `while i < n invariant (i <= n) decreases (n - i)`, the condition must be pure. The compiler proves strict descent without wraparound on each fall-through or `continue` path. A `break` or `return` has no back edge. Inspection reports `descent_proven` or, for a fixed range, `bounded_range`. The loop proof does not establish termination of calls inside the loop. Each index needs a separate range proof.

For `fn f(let n: u64) decreases (n)`, the measure uses `let` parameters or their fields. Each reachable direct call to the same instance must strictly decrease the measure from its value at function entry without wraparound. Inspection reports `recursion_descent_proven` only when the compiler proves descent and finds values that satisfy the path conditions for at least one such call. If the search exhausts its separate budget, inspection omits the flag. Mutual recursion, recursion across instances, and direct or indirect calls to external C functions or unresolved polymorphic functions give `E0708_UNSUPPORTED_RECURSION_DESCENT`, even in dead code. The proof covers direct recursive descent only. It does not establish total termination or a stack bound.

Place `invariant (i <= buf.len)` after the condition of a `while` loop or the range of a `for` loop. Establish it before the first condition test, even for an empty loop. Failure gives `E0705_LOOP_INVARIANT_ENTRY`. Restore the invariant on each path to the next iteration, including `continue`. Failure gives `E0706_LOOP_INVARIANT_PRESERVATION`. For example, a loop condition of `i < buf.len` permits the indexed read `buf[i]` while that fact holds.

### Universal range contracts

Use `(forall i in lo..hi: s[i] <= 127)` in a `requires`, `ensures` or loop `invariant` clause. The parentheses are required. The fresh `usize` binder includes `lo` and excludes `hi`. Prove `lo <= hi && hi <= s.len`. An empty range gives no information about any element.

Use one statically known `@host` array, `Slice` or `MutSlice` of integers or booleans. Endpoints can be `usize` literals, variables or host lengths. Join comparisons with `&&`. Compare the element at the binder with a scalar literal or variable of the same type. The verifier saves the current bounds. Facts apply only to that view and field. A write invalidates the backing storage facts. A loop can extend a verified prefix by checking or writing its next element.

The compiler emits no code for the contract. In `silexc inspect --json`, the optional function array `forall_proofs` gives the source offsets `start` and `end`, the obligation `kind` and the normalized `predicate`.

### Methods and ownership

A trait can declare `type Item;`. Bind it in the implementation with a definition such as `type Item = u32;`. Use `Self::Item` inside the trait and `T::Item` for a type parameter with the matching bound. A generic method can have a default body. An implementation can inherit that body or provide a matching override.

Use `T: Trait[Item = U]` to require that `T::Item` equals `U`. The compiler reports `E0234_ASSOC_TYPE_MISMATCH` if equalities conflict or the selected implementation gives a different type.

A trait can require bounds on an associated type, as in `trait Container { type Item: Hashable + Copy; }`. The compiler resolves each bound in the module that declares the trait. It checks the binding in each implementation with that implementation's own bounds. A missing proof gives `E0228_TRAIT_CONTRACT_MISMATCH`. Bounds do not disambiguate overlapping implementations. A declaration bound cannot contain an associated equality, another projection, a constant argument or a non-literal array length. These forms give `E0233_UNSUPPORTED_ASSOC_PROJECTION`.

Use up to 16 members in a projection, for example `T::A::B::C`. The first step uses the bounds on `T`. Each next step requires a unique matching trait on the preceding associated type. An equality such as `T: Outer[A = Concrete]` can resolve a step to a concrete type. An equality to a type parameter does not add new bounds to that parameter. Declare the bounds explicitly. Keep memory-space annotations out of the chain. Excess depth gives `E0113_NESTING_LIMIT_EXCEEDED`. Normalization and specialization share the compiler's work limits and give `E0805_GENERIC_INSTANTIATION_LIMIT` on exhaustion.

For `x: T::A::B`, use `x.read()` if the bounds on `B` identify one receiver method. The compiler checks that signature and keeps the selected trait when it specializes the call. A concrete receiver uses ordinary method lookup. Receiver modes, borrowing, spaces and capability checks apply at each call.

#### The Copy bound

Use `fn twice[T: Copy](copy x: T) -> T { let y = x; x }` to require a value that permits repeated reads and a trivial copy. Only the compiler can grant `Copy`. A user declaration or implementation gives `E0235_BUILTIN_TRAIT_FORBIDDEN`. A type parameter needs an explicit bound. A projection needs a declared bound or a normalized type that satisfies it.

Primitives, `()` and `!` satisfy `Copy`. Fixed arrays, `Option`, `Result`, non-linear enums and non-linear, non-scoped structs require every stored element or field to satisfy it. Linear and scoped types, views, arenas, file descriptors, capabilities, atomics, SPSC objects and MMIO regions fail this check. The same rule applies through nested fields.

#### Closed dispatch types

Use `dyn Trait[A, B]` for a trait with no type parameters. For a trait with type parameters, put its concrete type arguments first, as in `dyn Add[u32][A, B]`. The last list contains 1 to 64 distinct concrete first-class types in tag order. Each must implement the specified trait. A duplicate after alias expansion is an error. Dispatch does not support constant trait parameters. Each method needs a receiver, cannot have method type parameters and cannot use bare `Self` in another parameter or the result. All members must agree on the associated types used by the signatures. Invalid sets and signatures give `E0236_INVALID_DYN_TRAIT`.

```silex
trait Read { fn read(let self) -> u32; }
struct A {}
struct B {}
impl Read for A { fn read(let self) -> u32 { 1u32 } }
impl Read for B { fn read(let self) -> u32 { 2u32 } }
fn example() -> u32 {
    let d: dyn Read[A, B] = B{};
    d.read()
}
```

A member converts when the expected type is the closed type. Use `sink x` to transfer a named linear member. Use `d.read()` for a shared or copy receiver, `(inout d).update()` to change the stored member and `(sink d).close()` to consume it. The closed type is linear if any member is linear, even when the active member is not. It satisfies `Copy` only if all members do. Its memory space is the join of the member spaces. Each call requires the capabilities of all possible implementations.

Closed dispatch preserves parameter refinements, preconditions and postconditions. The caller must prove the preconditions. Each dispatch arm must establish the postconditions. A contract that reads the concrete receiver or its fields gives `E0236_INVALID_DYN_TRAIT` at dispatch because the wrapper receives the tagged enum.

The compiler stores a tag and inline payload. An exhaustive match calls the concrete methods. The receiver and arguments evaluate once. The normal stack budget includes this storage and the generated calls. Dispatch uses no heap allocation, vtable or function pointer. Trait methods run at runtime. A call in a constant initializer gives `E0802_COMPTIME_FORBIDDEN_OP`. Closed dispatch types cannot cross an `extern "C"` or `export "C"` boundary (`E0601`).

#### Receiver methods and generic methods

A trait can declare `fn id[T](let self, copy x: T) -> T;` or `fn read[const N: usize](let self) -> [u8; N];` without a default body. Match the count, kind, const type and bounds at each position in the implementation. Names can differ. Do not shadow enclosing parameters. The substituted signatures must agree on receiver and argument modes, types, spaces, capabilities, refinements and contracts. A concrete receiver supports type and const arguments. A receiver with a trait bound supports explicit type arguments only. Dispatch is static. Each specialization counts against the same budget and uses the defining package, implementation package and root dependency grants.

Declare an inherent `impl C` or `impl[T] Box[T]` in the module that defines the struct or enum. Each method name must be unique for the type across all inherent blocks. A name cannot match a variant. A trait with a default body can share method names with the inherent implementation. Other trait method conflicts give E0228. Mark a method `pub` for use outside the module. Use `C::new()` or `Box[u32]::new(1u32)` for associated functions. Associated calls can also pass the receiver as argument zero.

In a trait or implementation, the first parameter can be `let self`, `copy self`, `inout self` or `sink self`. The type is `Self`. Do not add a type annotation. Existing named parameters such as `let x: Self` keep the associated call syntax. For a receiver method, use `x.read()` for shared access or a copy, `(inout x).advance(buf)` for exclusive access and `(sink x).finish()` for transfer. A return refinement on a receiver method gives E0703. Use `ensures result ...` instead.

An inherent method can declare its own parameters, as in `fn map_with[U](let self, copy x: U) -> U` or `fn read_exact[const N: usize](inout self) -> [u8; N]`. Parameter names must be unique across the implementation and the method. Supply only the method arguments in `x.map_with[u32](v)` or `(inout r).read_exact[4]()`. The receiver supplies the implementation arguments. A method with constant parameters requires explicit arguments. For associated calls, use `C::zeros[4]()` or `Self::read_exact[4](inout self)`. The compiler checks the body of a const-generic function or method when it specializes the declaration. An uncalled template can therefore contain an unchecked body. The compiler permits up to 32 specialization rounds per package. If another round is necessary, it reports `E0805_GENERIC_INSTANTIATION_LIMIT`.

A direct call or constructor result can transfer ownership to a `sink self` method, as in `make().consume()` or `C { n: 1 }.consume()`. A local, field, index or block has no implicit transfer. Use an explicit `sink` on a place. Use of a transferred linear local or a non-linear move-only value (a capability, mutable view or SPSC endpoint) gives `E0302_LINEAR_USE_AFTER_MOVE`. Use of a copyable local after an explicit transfer gives `E0201_SECOND_CLASS_FORBIDDEN`.

In `silexc inspect --json`, a trait with generic methods has a `method_generics` object keyed by method name. Each parameter has a name, bounds and, for a constant, a `const_type`. An implementation record has a `target_type`, a `module` and a list of `methods`. The optional string field `"trait"` gives the source text of the implemented trait reference. An inherent implementation omits this field.

Dot lookup prefers an accessible inherent method. In a default trait body, a call on `self` first selects the declaring trait's method. Ambiguous trait lookup is an error. The compiler checks a generic receiver against its declared bounds. It evaluates the receiver once and passes its place and mode to the normal call checks before evaluating later arguments. Only slices and arrays, including arrays with a projected length, have a built-in `.len()` operation.

### Bare-metal targets (M17)

Use `--release --freestanding` for bare-metal builds. All bare-metal targets and both 32-bit WASM targets require a static stack budget. The default is 4096 bytes on 32-bit targets and 16384 bytes on 64-bit bare metal. Use `--max-stack-bytes` to set a different limit. The estimate adds the peak size of live SSA values to the fixed frame costs. It counts instruction inputs and outputs together and includes values live across branches and loop edges. Recursion, unknown external stack use and estimates above the limit give `E0606`. Freestanding ELF builds check the call chains again after code generation. For each function, the compiler uses the larger of the IR estimate and the frame in `.stack_sizes` plus any padding needed to realign the stack for local storage. A chain above the limit gives `E0606`. Missing or malformed measurements fail the build. The default for freestanding 64-bit Linux ELF is 16384 bytes. Bare-metal code has no hosted stack probes. Check the final machine code and allow space for interrupts and runtime code when you size each stack.

- On `x86_64-unknown-none-elf`, every function definition, including compiler helpers, has the LLVM `noredzone` attribute. Interrupts can use the 128 bytes below `%rsp`. The compiler can use SSE registers (`%xmm`) even for integer copies. Enable SSE before calling this code and preserve SIMD state across interrupts and context switches.
- On `aarch64-unknown-none-elf`, enable the MMU and map ordinary data and stacks as Normal memory before entry. Generated copies can use unaligned accesses. Permit these accesses to Normal memory and keep the stack pointer 16-byte aligned. Use aligned MMIO operations for Device memory.

### Function contracts and native output

Place `requires` and `ensures` after the return type. For example, the [parser](../benchmarks/systems/verified_slice_parser.sx) uses `requires off <= buf.len && HEADER <= buf.len - off ensures result <= buf.len`. Predicates can use scalar parameters, accessible scalar struct fields, slice and array lengths, and in-scope constants. In `ensures`, an `inout` place denotes its exit value. Use `old(self.off)` for the entry value of a scalar or scalar field. The caller saves entry values and invalidates mutable facts before applying the postcondition. The compiler checks each exit, including the error path of `?` after operand effects. The name `result` denotes a scalar return value. A sink parameter cannot appear in a postcondition. The caller must prove the precondition before the call. The compiler checks the postcondition on each normal return. A failed proof gives `E0702_REFINEMENT_UNPROVEN`. An `export "C"` entry point must check its inputs before calling a contracted helper. Declaring a precondition on that boundary gives `E0704_CONTRACT_BOUNDARY_FORBIDDEN`.

Use `silexc build app.sx -g --emit=obj,lib` for DWARF 4 line tables, types, parameters and locals. Release builds also support `--release -g --emit=llvm-ir`. The alias is `--debug-info`. Logical paths start at `/silex` and include embedded core, standard library and vendor sources. Map that directory to the source tree in the debugger. Optimized code can omit source lines. Any Clang diagnostic during object generation fails the build. Tests, checks, WASM and GPU output reject this option. For `x86_64-unknown-none-elf` and `aarch64-unknown-none-elf`, add `--freestanding`.

Both native backends verify the target format, section restrictions, exports and permitted undefined symbols before publishing output. The verifier checks archive members as well as standalone objects. A failed check gives `E0607_BINARY_VERIFY_FAILED` and prevents publication.

### WebAssembly host calls

Use `--release --emit=wasm`. The final module for `wasm32-unknown-unknown` must have zero imports. On `wasm32-wasip1`, `wasi_clock_time_get` needs `cap Clock` and `wasi_random_get` needs `cap Rng` and a mutable host byte slice. Grant each capability in the package policy. A grant alone creates no import. The verifier checks the linked imports against authorized operations and their signatures in `wasi_snapshot_preview1`. Missing grants give `E0503_MANIFEST_CAP_DENIED`. Unauthorized imports give `E0604_UNSUPPORTED_TARGET`.

Handle both variants of each `Result`. Clock IDs 0 through 3 are valid. Other IDs return error 28 without a clock call. The [entropy example](../benchmarks/wasi/wasi_entropy.sx) writes the digest only on success.

On `wasm32-wasip1`, call `wasi_fd_read(fs, fd, inout buf)` with a host byte buffer and `cap Fs[ReadOnly, Root("/")]` or `ReadWrite`. The call `wasi_fd_write(fs, fd, buf)` requires `ReadWrite`. Each returns `Result[usize, u32]`. Check short counts. A zero read indicates EOF. Stop on a zero write to avoid an infinite loop. An absent or oversized success count gives `Err(61)`. The verifier permits only the imports and signatures that the authorized operations need.

Raw `wasi_fd_read` and `wasi_fd_write` accept only stdio `0..=2`. For `fd >= 3`, both return `Err(8)` before a host call. Use `wasi_path_open_ro` with read authority or `wasi_path_open_create` with write authority to create or truncate a file. Each takes an Fs token, a preopened directory descriptor of at least 3 and a relative host byte path. If `dir_fd < 3`, both open operations return `Err(8)` (`EBADF`) before any preopen check. Reject empty paths, paths over 4096 bytes, NUL, backslash, colon and empty, dot or parent components. The final component cannot follow a symlink. The host confines intermediate components. A read-only open can return a directory.

For a WASI module that imports `path_open` and has a page-aligned stack, the linker reserves one additional 64 KiB page. This keeps a stack path clear of the end of linear memory. The stack budget stays the same.

On WASI, the root in a call must match the grant and parameter exactly. ReadWrite permits read access at the same root. For every `Fs` `Root(...)` policy on all targets, use an absolute path of at most 256 graphic ASCII bytes without backslashes, empty components, `.` or `..`. Only `/` can end in a slash. Raw stdio requires `Root("/")`. This root skips preopen name checks. For a narrow root such as `Root("/sandbox")`, both open operations check the guest preopen name byte for byte, including the leading slash. A failed check returns `Err(76)` before path validation or opening. Preopen names do not form a hierarchy. Pass a separate capability for each root.

Both open operations with `cap Fs[Mode, Root(R)]` return `Result[WasiFd[Root(R)], u32]`. The linear type `WasiFd` means exactly `WasiFd[Root("/")]`. Even when the open skips the preopen name check, this type cannot stand for a narrow root. Each handle read, write and close requires the same root as the handle and the required access mode. The compiler preserves the root through wrappers and function calls. You cannot change the root or construct a handle from an integer. The root exists only at compile time. Each handle uses one 32-bit descriptor with no runtime tag.

For `silexc` output, `wasm_verify` checks each function’s lowered operation and root pairs against the typed HIR calls and package grants. It checks the authorized import names and signatures in the linked WASM. It cannot recover roots from WASM integers or certify arbitrary third-party code. The trusted launcher must map the [relay](../benchmarks/wasi_fs_relay/wasi_sandbox_relay.sx) preopens `/in` and `/out` to distinct host directories with the correct rights. The WASI host must enforce containment and symlink restrictions on `path_open`.

The result holds a linear, host-only `WasiFd` or an errno. The compiler closes any returned stdio descriptor and reports `Err(8)`. Pass the handle by `inout` to `wasi_fd_read_handle` or `wasi_fd_write_handle` with the corresponding Fs authority. Call `wasi_fd_close(fs, sink fd)` with at least read authority. Close consumes the handle even on error. Never copy, overwrite or discard an open handle. The host controls guest linear memory. The guest checks faulty counts. It trusts the host to preserve memory integrity.

### Explicit memory clearing and aggregate storage

`secure_zero(inout buf)` returns `()` and needs no capability. Use an exclusive `MutSlice[T]` in host or enclave memory. The element type must be `u8`, `u16`, `u32`, `u64` or `usize`. The usual range, lifetime and mutable loan checks apply. The call overwrites every byte of the slice with zero before it returns. An empty slice causes no store. The compiler must retain these stores even for dead data. The call cannot clear copies or register spills outside the slice. Keep secrets in enclave storage. Each enclave slot still needs a full wipe on every exit.

New host bindings and aggregate returns can use the final storage directly. A repeat evaluates its element once. A mutating assignment evaluates the right side before it changes the destination. Enclave aggregates keep separate initialization and full-slot cleanup.

### Native clocks and random bytes (M69)

Declare `Clock` or `Rng` in the package policy. Obtain a token with `cap_clock(root)` or `cap_rng(root)`. Each call borrows the token. The hosted linker and the offline verifier use separate runtime units and symbol prefixes for these two grants.

| Call | Success value |
|---|---|
| `clock_monotonic_ns(c)` | `u64` nanoseconds from a monotonic clock |
| `clock_utc_secs(c)` | `u64` seconds since the Unix epoch |
| `rng_fill(r, inout dst)` | `()` after filling a host `MutSlice[u8]` |
| `rng_fill_enclave(r, inout dst)` | `()` after filling a `MutSlice[u8]@enclave` |

Each call returns `Result[T, i32]`. Clock failures return the OS error before the runtime reads the timestamp. Negative seconds give error 22. Empty destinations succeed without an OS call. Linux retries `getrandom` only for `EINTR` and rejects zero progress. macOS calls `getentropy` in chunks of at most 256 bytes. On failure the runtime clears the written prefix with volatile stores. On macOS it also clears the failed chunk. The IR verifier requires a full volatile wipe of each dirty enclave stack slot on every exit.

Linux permits clock reads in the base filter. Time can also come from the vDSO. The Clock token controls Silex calls. Linux seccomp permits `getrandom` only with Rng. On macOS 27.3 arm64, a live probe under the default-deny Seatbelt profile read both clocks and filled 513 bytes with `getentropy` with the Rng bit set and with it clear. Seatbelt did not enforce that bit. On this platform the Rng guarantee covers Silex capability checks and executable import verification only.

### Native file access

Declare the widest permitted root in the package manifest. For example, use `capabilities = ["Fs[ReadWrite, Root(\"/data\")]"]` under `[policy]`. A dependency needs both a local grant and a grant on its dependency edge. Extract a capability with `let fs: cap Fs[ReadOnly, Root("/data/input")] = cap_fs(root);`. Use `attenuate` to remove write permission or select a descendant by complete path components.

`FileHandle[ReadOnly, Root("/data/input")]` and its `ReadWrite` form are linear. Each uses one host `i32` descriptor. Mode and root must match exactly. Transfer a handle with `sink` and close it exactly once on each path. A failed close also consumes it. Handles cannot cross the C ABI or appear in arrays or non-linear fields. All operands must be in host memory except the destination of `fs_read_enclave` and `fs_read_enclave_strict`. Declassify enclave data before writing it to a file.

| Operation | Success value |
|---|---|
| `fs_open(fs, path, flags)` | A handle with the capability's brand. The path is a relative byte slice. |
| `fs_read_enclave(inout h, inout dst)` | Read directly into `MutSlice[u8]@enclave` with a ReadOnly or ReadWrite handle. The result is `Result[usize, i32]`. An error wipes the full destination before returning. A short successful read changes only the bytes read. |
| `fs_read_enclave_strict(inout h, inout dst)` | Read a complete private file into `MutSlice[u8]@enclave` with a ReadOnly handle. The result is `Result[usize, i32]`. Success returns the file size and clears the rest of the destination. An error wipes the full destination. See [strict enclave reads](#strict-enclave-reads-m128). |
| `fs_read(inout h, inout buf)`, `fs_write(inout h, data)` | Byte count as `usize`. Check for short transfers. |
| `fs_pread(inout h, offset, inout buf)`, `fs_pwrite(inout h, offset, data)` | Byte count at a `u64` offset. The file position does not change. |
| `fs_sync(inout h)`, `fs_close(sink h)` | Unit. Sync uses full sync on macOS. |

Each operation returns `Result[T, i32]`. Use the `u32` flags `FS_OPEN_READ` (1), `FS_OPEN_WRITE` (2), `FS_OPEN_CREATE` (4), `FS_OPEN_EXCL` (8), `FS_OPEN_TRUNC` (16) and `FS_OPEN_APPEND` (32). Combine them with `|`. Select read or write or both. Creation, exclusive creation, truncation and append require write. Exclusive creation requires create. Append excludes truncation and positioned writes. Write flags, writes and sync require ReadWrite. New files use mode `0600`. A transfer is limited to `0x7fff_f000` bytes. The offset plus the original length must fit in a signed 64-bit integer.

Portable errors are EPERM (1), ENOENT (2), EIO (5), E2BIG (7), EBADF (9), EAGAIN (11), ENOMEM (12), EACCES (13), EEXIST (17), EXDEV (18), ENOTDIR (20), EISDIR (21), EINVAL (22), EMFILE (24), EFBIG (27), EPIPE (32), ENOSYS (38), ELOOP (40), EOVERFLOW (75), EMSGSIZE (90), ETIMEDOUT (110), ECONNREFUSED (111) and EOTHER (255).

The runtime copies paths before use. Roots can contain up to 256 bytes and relative paths up to 4096 bytes. NUL, backslash, empty components, dot and double dot are invalid. Use canonical absolute roots without symlinks. Linux requires `openat2` (kernel 5.6 or later) and fails closed if unavailable. macOS uses `O_NOFOLLOW_ANY` for the base and checks each child directory and device. Use `/private/tmp` in place of its symlink. Only regular files are permitted. Writes require a single link. The runtime checks the opened descriptor before truncation.

Protect the directory tree from concurrent changes by untrusted host processes. Use OS isolation and a mount that disallows devices. The runtime alone cannot prevent hostile same-filesystem directory renames, device swaps between checks, or new hard links after validation. Pure test blocks have no root authority. Run native I/O integration tests as [host executables](CLI_AND_DIAGNOSTICS.md#native-executables).

#### Strict enclave reads (M128)

`fs_read_enclave_strict` reads from offset 0 to the end of the file and does not move the file position. The file must be a nonempty regular file with one link and mode exactly `0600` or `0400`. Its owner must be the effective user, so a root-owned file is rejected unless the process runs as root. The descriptor must be open for reading only.

The runtime compares `fstat` results from before and after the read. The device, inode, owner, group, mode, link count, size, modification time and change time must match.

| Error | Cause |
|---|---|
| EPERM (1) | Wrong owner, mode, link count or access mode, or a metadata change during the read |
| EIO (5) | The file ended early |
| EBADF (9) | The descriptor is below 3 |
| EINVAL (22) | An empty file or a file that is not regular |
| EFBIG (27) | The file is larger than the destination |

Other system call failures return their portable error. `EINTR` is retried. A host, DMA or GPU destination gives `E0401`, a ReadWrite handle gives `E0510`, a missing manifest grant gives `E0503`, and freestanding and WebAssembly targets give `E0604`.

The checks do not authenticate the bytes. They do not inspect extended POSIX or macOS ACLs. They cannot detect a concurrent in-place write that leaves the compared metadata unchanged. Verify a digest, signature or authenticated encryption tag before you use the data.

#### Read-only snapshots

On 64-bit hosted targets, `fs_mmap_ro(sink h, max_bytes)` consumes a confined ReadOnly file handle on success or failure. It returns `Result[MmapRo[Root(p)], i32]` with the same filesystem root. You can use a policy alias such as `MmapRo[@weights_root]`. The linear host descriptor holds a pointer and a length in 16 bytes.

Set the byte limit from 1 through 4,294,967,296. An invalid limit or an empty file gives EINVAL. A file larger than the limit gives EFBIG. The runtime copies the file into private anonymous memory and checks for EOF. Premature EOF or a detected increase in size gives EIO. Concurrent writes during the copy can produce a mix of old and new data. The runtime makes the copy read-only before it returns. Later changes to the file cannot change the copy.

Use `mmap_as_slice(m)` to borrow a host `Slice[u8]` from a named owner. You can pass the view to a function or a SIMD operation. Keep the owner alive until the last use of all derived views. Do not return the view or send it to a worker. Call `mmap_close(sink m)` once on every path or transfer ownership. It returns `Result[(), i32]`. An unexpected unmap failure terminates the process with exit code 126.

Under Sandbox, Linux returns EPERM for `mmap` or `mprotect` with `PROT_EXEC`.

##### Strict snapshots (M120)

`fs_mmap_ro_strict(sink h, max_bytes)` has the same signature, capability rules, limits and result type as `fs_mmap_ro`. It also checks the metadata of the open file. Before the copy, the file must meet all of these conditions, or the call returns EPERM:

- The owner is root or the effective user of the process.
- The link count is exactly 1.
- The mode has no group or other write bit, no setuid bit and no setgid bit.

After the copy and the EOF check, the runtime reads the metadata again. The device, inode, owner, group, mode, size, modification time and change time must be the same, and the link count must still be 1. Any difference gives EPERM, and the runtime unmaps the copy. Limit and size errors (EINVAL, EFBIG) take precedence over EPERM. The call always closes the handle.

This is a comparison of two POSIX metadata observations. It detects a change that the filesystem reports in those fields. It does not authenticate the bytes, and it does not prove that no write occurred: timestamp resolution and delayed timestamp updates can hide one. Both observations are `fstat` results for the open descriptor. The call does not examine non-POSIX access control lists or parent directories. It does not prevent writes through a writable descriptor or mapping that existed before the call. The owner and root can still change the file. If the content must be authenticated, verify a cryptographic digest or signature over the bytes of the sealed snapshot, not over the file.

### Native networking and Reactor

Grant only the endpoints the program needs. A server that also connects to its own listener can use this manifest.

```toml
[policy]
capabilities = ["Net[Listen(\"127.0.0.1:8080\")]", "Net[AllowHost(\"127.0.0.1:8080\")]"]
```

Extract each grant separately with `cap_net(root)`. The declared result type selects the policy. For example, use `let server: cap Net[Listen("127.0.0.1:8080")] = cap_net(root);`. Unrestricted `Net` permits both operations and can attenuate to either policy. The two restricted policies cannot convert to each other or to `Net`. A dependency needs both its own grant and the root package's grant on its dependency edge.

Native operations require a port from 1 through 65535. Use four decimal IPv4 octets without leading zeros. `Listen` requires an IPv4 literal. `AllowHost` also accepts a lowercase ASCII DNS name. The host bytes and port must match the grant exactly. An IPv4 literal bypasses DNS and can explicitly grant a private address. For a restricted name other than `localhost`, the runtime resolves an absolute DNS name and rejects the entire answer if any address is outside the permitted global unicast ranges. This includes private, loopback, metadata, documentation, mapped and translation addresses. The runtime resolves restricted `localhost` without a trailing dot for local host file lookup and denies the connection. Unrestricted `Net` skips that filter. After validation, UDP uses only IPv4 addresses. DNS can block and allocate inside libc. The literal path and reactor use no heap.

Each of `TcpStream[P]`, `TcpListener[P]`, `UdpSocket[P]` and `Reactor[P]` owns one non-blocking host descriptor represented by an `i32` of at least 3. The policy brand must match exactly. Use host operands only. Handles cannot cross the C ABI or appear in arrays or non-linear structs. Close each handle once on every path, including early returns. A close consumes the handle even if it fails. Operations return `Result[T, i32]` with the [portable file error numbers](#native-file-access).

| Operation | Success value or effect |
|---|---|
| `net_tcp_bind(cap, host, port)`, `net_udp_bind(cap, host, port)` | A listener or bound datagram socket with the bind policy |
| `net_tcp_connect(cap, host, port, timeout_ms)`, `net_udp_connect(cap, host, port)` | A stream or connected datagram socket with the outbound policy. TCP uses a `u32` timeout in milliseconds. |
| `net_tcp_accept(inout listener)` | A stream with the listener's brand |
| `net_tcp_read(inout stream, inout buf)`, `net_tcp_write(inout stream, data)` | A `usize` byte count. Check for short transfers. |
| `net_tcp_shutdown_write(inout stream)` | Unit. Send EOF to the peer after queued writes. Reads remain available. Repeated calls on a live stream succeed. An invalid or closed handle returns error 22. The stream still needs a final close. |
| `net_udp_send(inout socket, data)`, `net_udp_recv_from(inout socket, inout buf, inout peer)` | A datagram byte count. A truncated datagram gives error 90 (`SX_EMSGSIZE`). On this error, buffer contents are unspecified and can vary by platform. |
| `reactor_new(cap)` | A reactor with any valid native network policy |
| `reactor_register_*` and `reactor_deregister_*` | Unit. Replace `*` with `tcp_stream`, `tcp_listener` or `udp`. |
| `reactor_poll(inout r, timeout_ms, inout events)` | A `usize` event count, at most 64. Use a nonempty `MutSlice[NetEvent]` and an `i32` timeout. Use -1 to wait indefinitely or 0 to check immediately. |
| `net_tcp_close`, `net_listener_close`, `net_udp_close`, `reactor_close` | Unit. Pass the handle with `sink`. |

Register with `reactor_register_tcp_stream(inout r, stream, token, interest)`. The reactor borrows the socket. Their brands can differ. Both grants are required. Set the `u32` interest to 1 for read, 2 for write or 3 for both. A duplicate gives error 17. Events are edge-triggered. Drain each ready socket until error 11 (would block). **Deregister before close** with `reactor_deregister_tcp_stream(inout r, stream)` or the matching listener or UDP function. macOS tracks up to 256 registrations across reactors. macOS checks for stale registrations on descriptor reuse and when the table is full.

The two built-in value structs are copyable. `NetEvent` has a caller-supplied `token: u64`, `readiness: u32` (read 1, write 2, error or hangup 4) and `_pad: u32`. Equal tokens on different descriptors remain separate events. `NetAddrV4` has `ip: u32` in network byte order, `port: u16` in host byte order and `_pad: u16`. Peer data grants no authority. Both runtimes write zero to padding.

For `--emit=exe`, the entry function cannot have a `requires` clause. Do not combine `exe` with `obj`, `lib` or `header`. See [native executables](CLI_AND_DIAGNOSTICS.md#native-executables) for linking and verification.

### Native processes and startup confinement

Use a hosted executable for these policies. The compiler checks the grants of all linked packages together. A process grant cannot coexist with any writable file grant. A sandbox grant cannot coexist with any process or network grant, including restricted endpoints. Both new policies permit only exact attenuation. Neither policy is available on WASI.

#### Locked service grants

A root function can call a public, nongeneric dependency function with a first parameter of `let root: RootCap`. For this call, the dependency can use its own `Proc[Exec]`, read-only `Fs` and `Declassify` grants without granting them to the root package. Each grant must also appear on the root dependency edge. Inherent methods follow the same signature rules. A method with a receiver before the root parameter cannot qualify. Functions with a separate implementation package for a default trait body cannot use this exception as caller or callee. The rule excludes additional mutable parameters and capabilities or OS handles in the remaining parameters or result. For `Declassify`, every parameter must have host memory space and a type whose inherent memory space is host. Other calls retain transitive grant checks. Trait contracts and enclave effect checks include delegated calls. Direct access in the root still needs a root grant.

#### Process ownership

Pin each executable separately in the manifest. For example, set `capabilities = ["Proc[Exec(\"/opt/tools/filter\")]"]` under `[policy]`. Extract the token with `let c: cap Proc[Exec("/opt/tools/filter")] = cap_proc(root);`. The absolute path must contain 2 through 256 graphic ASCII bytes. Do not use quotes, backslashes, empty components, a trailing slash, `.` or `..`. There is no wildcard, shell or PATH search.

The table uses `P` for the exact process policy. Every operation returns `Result[T, i32]` with a positive portable error on failure. Use host memory for all arguments and results.

| Operation | Success value |
|---|---|
| `proc_pipe(c)` | A linear `PipePair[P]` |
| `proc_spawn(c, argv)` | A linear `ProcessHandle[P]` with all three standard streams on `/dev/null` |
| `proc_spawn_io(c, argv, sink input, sink output, sink errors)` | A process with one read end for stdin and two write ends for stdout and stderr |
| `proc_wait(sink h)`, `proc_kill(sink h)` | A copyable `ProcExit`. Kill sends SIGKILL before the wait. |
| `pipe_read(inout p, inout buf)`, `pipe_write(inout p, data)` | A `u64` byte count. A zero read means EOF. A broken pipe returns 32. |
| `pipe_read_timeout(inout p, inout buf, timeout_ms)` | A `usize` byte count or error 110 on timeout. The caller retains the reader. |
| `proc_wait_timeout(sink h, timeout_ms)` | A `ProcExit` or error 110 after the runtime sends SIGKILL and reaps the child. The call consumes the handle. |
| `pipe_read_close(sink p)`, `pipe_write_close(sink p)` | Unit |

Use `let PipePair { reader, writer } = sink pair;` to obtain a `PipeRead[P]` and a `PipeWrite[P]`. Both are 32-bit descriptors. Close each end once or transfer it to `proc_spawn_io`. The call closes all three transferred ends in the parent, including on failure. Drain the output streams to prevent blocking on a full pipe. Use wait, timed wait or kill exactly once for each process. The 64-bit handle identifies a generation and one of 64 slots. A stale handle returns 22. A failed reap invariant stops the program. No handle can cross the C ABI.

Both timeout calls take a `u32` interval in milliseconds. They use a monotonic deadline. An interrupted system call does not renew the interval. Zero requests an immediate check.

`ProcExit` has a `kind: u8`, three zero padding bytes and a `code: i32`. For kind 0 the code is the exit status (0 through 255). For kind 1 it is the signal number.

Pass an empty byte slice or up to 64 extra NUL-terminated arguments in at most 8192 bytes. A missing terminator returns 22. Exceeding a limit returns 7. The runtime snapshots the bytes, uses the pinned path for argument zero and gives the child an empty environment.

The runtime rejects symlinks, scripts and executables without native binary magic. The file and each ancestor must belong to root or the effective user. Group and other users must have no write permission. The file must be regular and executable without set-user-ID or set-group-ID bits. Linux executes the checked descriptor with no new privileges. macOS resolves the checked path again for `posix_spawn`. Concurrent replacement by the same user is outside this protection. Install trusted tools in root-owned directories and protect the tools themselves from replacement.

#### Bounded process arguments (M80)

Declare `capabilities = ["Args"]` in `[policy]`. Each calling package and each dependency edge that uses Args needs the grant, including calls through helpers. Use `let a = cap_args(root);`. A missing token gives `E0502`. A missing grant gives `E0503`. Hosted `check` and native `build --emit=exe` support Args. Object, library, freestanding, WASM and WASI builds give `E0604`. Package and workspace tests can run with an Args declaration. The test runner does not grant Args. A test that calls `cap_args` gets `E0503`. It rejects `--allow-caps=Args` with `E0506`.

At startup, native `main` calls `__silex_args_init(argc, argv)` before Sandbox and user code. It excludes the program name and environment. It exits with status 126 if `argc < 1`, if `argv` or a user argument pointer is null, if there are more than 256 user arguments or if any argument exceeds 4096 bytes. It examines at most 4097 bytes per argument. The runtime owns a private copy that cannot change after initialization. With Sandbox, confinement follows immediately. A confinement failure exits with status 126. Args adds no sandbox flag.

`args_count(let a: cap Args) -> usize` returns the number of user arguments. `args_copy(let a: cap Args, copy idx: usize, inout dst: MutSlice[u8]) -> Result[usize, i32]` uses zero-based indices. It checks these conditions in order.

| Condition | Result |
|---|---|
| Index at or above the count | `Err(22)` |
| Byte length greater than the destination length | `Err(34)` |
| Invalid RFC 3629 UTF-8, including overlong sequences, surrogates, truncated sequences and values above U+10FFFF | `Err(84)` |

An error leaves the entire destination unchanged. Success copies the exact bytes without a terminator and returns `Ok(length)`.

#### Sandbox startup

Declare `capabilities = ["Sandbox"]` in the root manifest for computation without file access. Add explicit file grants for directories that the program needs. The compiler encodes the combined file grants in read-only memory. The descriptor starts with a version byte, a flags byte and a little-endian 16-bit count of at most 64. Version 1 permits bits 0 (threads) and 1 (FIFO streams). Version 2 also permits bit 2 (Rng). The compiler emits version 2 for Rng and version 1 otherwise. There is no clock bit. Unknown versions, unknown bits and incomplete entries stop startup and verification. Each entry contains mode 1 (read) or 2 (read and write), a little-endian 16-bit byte length and the absolute root bytes. Use canonical roots without quotes or backslashes.

Before calling Silex code, the entry point closes inherited descriptors above 2 and, by default, redirects standard input, output and error to `/dev/null`. Linux requires Landlock ABI 3 or later and a synchronized seccomp filter. File grants do not permit execution, links or special file creation. macOS uses a default-deny Seatbelt profile with the declared file subpaths, self process information and three system queries (`hw.ncpu`, `hw.pagesize`, `kern.osrelease`). Any startup failure exits with status 126 before `main` runs. This can occur inside an existing sandbox.

After policy validation and descriptor cleanup, startup saves a private duplicate of open stderr. It closes the duplicate after confinement and before user code. A close failure stops startup. On failure, the runtime can send a fixed stage name and numeric error to the original stderr, for example `silex-sandbox: stage=seatbelt errno=1`. It omits policy paths and system error text. A readiness check skips full pipes. A timer limits a write if another writer fills the pipe after the check. Import checks apply to the executable as a whole.

#### Standard streams in a sandbox

Only the root package can declare `Stdio`. It also needs `Sandbox` and a hosted executable. With both grants, startup checks that descriptors 0 and 1 are FIFOs. A regular file, terminal, socket or missing descriptor causes exit 126. The runtime ignores SIGPIPE and redirects descriptor 2 to `/dev/null` before it installs confinement.

Use `let c: Cap[Stdio] = cap_stdio(root);` and `stdio_take(sink c)`. The call returns `Result[StdioPair, i32]`. An atomic latch permits only one successful call per process. Later calls return `Err(16)`, even after both streams close. Use `let StdioPair { stdin, stdout } = sink pair;` to obtain the linear handles.

| Operation | Result |
|---|---|
| `stdin_read(inout s, inout buf)` with `Stdin` and `MutSlice[u8]` | `Result[usize, i32]`. Zero indicates EOF for a nonempty buffer. |
| `stdout_write(inout s, buf)` with `Stdout` and `Slice[u8]` | `Result[usize, i32]`. A closed reader gives `Err(32)`. |
| `stdin_close(sink s)` or `stdout_close(sink s)` | `Result[(), i32]`. Close each handle once. |

#### Executable policy

Each hosted executable contains a read-only `silex_policy` descriptor. It starts with ASCII `SILEX-POLICY`, byte 1 and a little-endian 32-bit record count. Each record has three UTF-8 fields. Each field starts with a little-endian 32-bit byte length. The fields are the package key, lock digest and canonical capability spelling. Root capability records use `$root` and an empty digest. A nonempty config or alias table adds a `$root` record with the settings SHA-256 digest and the marker `$settings`. A dependency uses its manifest key and verified lock digest. The compiler sorts distinct records by the three fields. Each sandbox executable also contains the separate `silex_sandbox_policy` startup descriptor.

An Args grant adds the canonical text record `Args`. The compiler keeps the policy, optional sandbox descriptor and runtime unit index in separate read-only sections. The index preserves the linked units and ELF startup addresses when local symbols are stripped. Verification checks these sections against the trusted member policy. Each nonzero startup address in a stripped ELF index must point to file data in an executable load segment. It rejects unknown reserved runtime symbols and missing, duplicate or malformed policy descriptors with `E0607`. Use a trusted SHA-256 pin to check the complete image.

The linker and [offline verifier](CLI_AND_DIAGNOSTICS.md#offline-executable-verification) check each descriptor byte in a single immutable file mapping. No writable segment can share a descriptor page. ELF relocations must target writable data outside executable segments. Mach-O chained fixups cannot target a policy segment.

#### Wrapping multiplication

`wrapping_mul_u64(copy a: u64, copy b: u64) -> u64` returns the low 64 bits of the product. It works in host and enclave memory. Neither backend inserts an overflow check.

Silex v1.0 does not support self-hosting.

### Structured threads and enclave atomics

Declare `capabilities = ["Thread"]` under `[policy]`. Use the exact grant in each package and on each dependency edge that needs it. Use a hosted executable. A root `Sandbox` confines the program before the first worker starts. On Linux, the filter permits thread creation only with this grant. It forces `clone3` to fall back to `clone` and requires `CLONE_THREAD` without namespace flags.

```silex
fn twice(let n: u32) -> u32 { n + n }
fn main(sink root: RootCap) -> i32 {
    let t: Cap[Thread] = cap_thread(root);
    let h: ThreadHandle[u32] = thread_spawn(t, twice, 21u32);
    let answer = thread_join(sink h);
    if answer == 42u32 { 0i32 } else { 1i32 }
}
```

A generic caller can start a concrete worker. Use a direct name for a concrete top-level worker. A kernel, C export, generic function, function with a `requires` clause or function with a refined parameter or result cannot serve as a worker. Pass host primitives, unit, copyable aggregates and capabilities by `let`. Use `sink` for an owned aggregate or a producer or consumer endpoint. The compiler checks fields and array elements recursively. Views, atomics, arenas, device storage, OS handles and thread handles cannot cross this boundary. The result must be copyable host data without capabilities or endpoints.

Join each handle exactly once. A handle is linear and scoped. It cannot leave the function, enter a result or enum, or cross the C ABI. A channel loan stays active until join, even on a path that loops forever. Enclave control flow cannot select a spawn or join. DMA data remains untrusted through worker calls, channels and joins.

The runtime has 64 slots and a 2 MiB stack per worker. The argument block and result can each use up to 65,536 bytes with power-of-two alignment through 4,096 bytes. The compiler checks both limits after monomorphization and reports `E0606` for an excessive transfer. Zero-byte transfers need no allocation. Join checks the handle generation, result layout and completion flag, copies the result, then wipes and frees both buffers. An invalid transfer, exhausted table or thread failure terminates the process with status 125.

#### Scoped parallel chunks

On a 64-bit hosted CPU, use `par_for_chunks` with a `Thread` grant. The caller shares the work and waits for all workers before the call returns.

```silex
fn fill(let i: usize, inout chunk: MutSlice[usize], copy bias: usize) {
    for j in 0..chunk.len { chunk[j] = i + bias; }
}
fn run(let t: cap Thread, inout out: MutSlice[usize]) -> Result[(), i32] {
    par_for_chunks(t, 4usize, 2usize, fill, inout out, 10usize)
}
```

An internal host caller can take `let t: cap Thread` or `copy t: cap Thread`. The thread count includes the caller. Use 1 through 64 threads and a positive chunk length. Invalid counts or lengths give `Err(22)`. An empty output with valid arguments gives `Ok(())` without a worker call. Each nonempty chunk gets a zero-based index. Only the last chunk can be shorter than the requested length. Execution order can vary.

Use a concrete host function with no parameter or return refinement and no `requires` clause. Its first parameter is a `let` or `copy` index of type `usize`. Its second parameter is the exclusive output chunk. Its return type is `()`. The element size must be positive. Pass up to eight more arguments. Each can be a shared `let Slice[T]` or a `let` or `copy` value of at most 256 bytes. Elements and values must be copyable host data without capabilities, handles, atomics, scoped storage or refined fields. A shared slice can come from `mmap_as_slice(m)`. Keep the mapping open until the call returns. Shared inputs must be disjoint from the output.

The process has 64 extra worker slots for parallel chunks and 64 separate slots for spawned threads. When slots or threads are unavailable, the caller and any workers already started complete all chunks. A failed join terminates the process with status 126. The compiler requires a known, non-recursive stack estimate. The limit is 1,572,864 bytes for worker threads and 6,291,456 bytes for hosted entry points that reach this operation. The estimate includes the trampoline and the worker on the caller's stack.

Use `atomic_u32_new` or `atomic_u64_new` to initialize an enclave cell, for example `let a: AtomicU64@enclave = atomic_u64_new(0u64);`. Load, store and fetch-add preserve the cell's space. Enclave compare-and-swap is forbidden. Storage that contains an atomic cell must keep the same space through a borrow, including through a slice, array, struct or enum.

### DMA word access and GPU transfers

`dma_read_u32` and `dma_read_u64` accept either `Slice[u8]@dma_shared` or `MutSlice[u8]@dma_shared` as a read-only source and take a byte offset of type `usize`. They return an untrusted host scalar. The corresponding `dma_write_u32` and `dma_write_u64` take an `inout MutSlice[u8]@dma_shared`, the offset and a scalar of the specified width. Offsets and stored values must be allowed to flow to host memory. These calls and `dma_fence()` are forbidden in kernels and compile-time functions.

The caller supplies a live byte window. Each access traps on a null base, a wrapped address, a misaligned offset or address, or a range outside the window. The range check first requires `offset <= len`, then `width <= len - offset`. Both 64-bit operations require a 64-bit target. Volatile accesses and device fences do not provide atomic read-modify-write operations.

`dma_read_pod[T](window, offset)` returns an untrusted host copy. `dma_write_pod[T](inout window, offset, value)` writes a host value. Both use the DMA byte windows and checks above with the size and alignment of `T`. The compiler accepts only fixed-width signed or unsigned integers of 8, 16, 32 or 64 bits, nonempty arrays of valid elements, and nonempty `@repr(C)` structs of valid host fields whose struct type name, fields (transitively), and generic type arguments are visible (`pub` or defined in the calling module; foreign private types, fields, or phantom type arguments reject with `E0308_PRIVATE_FIELD`). No internal or tail padding, refinements, linear types or scoped types are permitted. Transfers use volatile accesses and can tear. Validate the private copy before use.

`core.dma_ring` requires coherent or uncached DMA RAM with atomic 32-bit header access. Use one producer and one consumer, the same window on every call, and a power-of-two capacity from 2 through 65536. Initialize the header and both endpoints with the same cursor while both peers are idle. Initialization reads the first slot to check alignment. Both peers must acquire the other cursor, fence before and after slot access, then release their own updated cursor.

Use `spsc_channel_new[T, N]` with plain copyable host data and a power-of-two capacity from 2 through 2³¹. Use `spsc_split(inout q)` once per active loan. Pass each field by `inout` locally. To transfer an endpoint, use `let SpscSplit { producer, consumer } = spsc_split(inout q);` and pass `sink producer` or `sink consumer` to a worker. Keep the queue in its host frame. Never transfer an endpoint to an interrupt handler. The producer checks the unsigned wrapping difference `head - tail < N`. The consumer checks `head != tail`. Each side acquires the peer cursor before slot access and releases its own cursor after slot access.

Use `dma_atomic_load_u32` or `dma_atomic_store_u32` for aligned volatile atomic status access. Both accept Relaxed and SeqCst. Loads also accept Acquire and stores accept Release. The u64 forms require a 64-bit target. These operations use the same window checks as DMA word access. Treat loaded data as untrusted.

Use `dma_atomic_fetch_add_u32`, `dma_atomic_fetch_add_u64`, `dma_atomic_cas_u32` and `dma_atomic_cas_u64` only for CPU-to-CPU synchronization on coherent, cacheable, shareable memory. No DMA master or device may write the same atomic word concurrently. Each operation takes an exclusive DMA byte window and a checked byte offset and returns the old word. Addition wraps. CAS takes expected and desired values and separate success and failure orders. Failure cannot release or exceed the success order. RV32 and Thumb support only u32. WASM supports none.

In `core.dma_ring`, use `DmaRing64Producer` and `DmaRing64Consumer` on a 64-byte aligned base. The tail starts at byte 0, the head at 64 and slots at 128. Each CPU publishes with Release and reads the peer cursor with Acquire before access or reuse. A CPU with 128-byte lines needs a 128-byte stride for isolation.

Use [`core.dma_mpsc`](../benchmarks/systems/dma_mpsc64.sx) for multiple CPU producers and one consumer on x86_64 or aarch64. Use coherent, cacheable, shareable memory aligned to 64 bytes. Assign a distinct ring ID per buffer and keep one linear consumer across all processes. For each `ring_id`, all producers and the consumer across cores MUST use the same payload type `T`. Initialize while idle with a power-of-two capacity of at least two and a pointer-free Copy POD payload aligned to at most 64 bytes. The identity, enqueue cursor and slots start at bytes 0, 64 and 128. Only the consumer holds the head cursor. On CPUs with 128-byte cache lines, the 64-byte spacing in `DmaMpscRing64` does not isolate the header from the cursor. Isolation requires a 128-byte stride.

`try_push` returns `Ok(false)` for a full ring and error 3 when the retry budget runs out. The ring can block. If a producer stops after reservation, `try_pop` returns `Ok(None)` even when later slots are ready. Error 1 indicates an invalid layout or identity. Error 2 indicates an impossible peer sequence.

Call `silex_gpu_rt_init(SILEX_GPU_RT_ABI_VERSION)` (`2u`; version `1u` returns `SILEX_GPU_ERR_ABI_MISMATCH`) before opening a session. Every ABI v2 operation is serialized under a process mutex and completes synchronously before returning; multi-tenant isolation requires separate OS processes. `silex_gpu_session_open` takes `(mode, protection, device_ordinal, out_session)`: the simulator (`sim.c`) accepts `SILEX_GPU_MODE_SIM` with `device_ordinal == 0` and rejects `SILEX_GPU_MODE_REAL` with `SILEX_GPU_ERR_UNSUPPORTED`; the opt-in host-C CUDA Driver API backend (`runtime/silex_gpu_rt_cuda.c`, pinned by absolute `SILEX_CUDA_DRIVER_PATH` and verified in CI via mock `libcuda`/`libnvidia-ml`, not physical GPUs) accepts `SILEX_GPU_MODE_REAL` + `SILEX_GPU_PROT_ORDINARY`, rejects `SIM` with `UNSUPPORTED`, and in default builds rejects `REAL + CONFIDENTIAL` with `SILEX_GPU_ERR_ATTESTATION_REQUIRED`. When compiled opt-in with absolute `SILEX_NVML_PATH`, `REAL + CONFIDENTIAL` opens an **attest-only** (`ctx == NULL`) session after verifying NVML PROD CC state (`environment == 2 && ccFeature == 1 && devToolsMode == 0`), PCI Bus ID binding (`cuDeviceGetPCIBusId` → `nvmlDeviceGetHandleByPciBusId_v2`), and MIG disabled (`cur == 0 && pend == 0`): ONLY `silex_gpu_attest` (emitting canonical `SXGA` v1 up to `SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES = 13364u`) and `silex_gpu_session_close` are permitted, while all 11 other session operations return `SILEX_GPU_ERR_ATTESTATION_REQUIRED` with zero CUDA calls. `silex_gpu_buffer_alloc` rejects zero-length allocations on both backends and zeroes memory before returning; `silex_gpu_buffer_free` and `silex_gpu_session_close` synchronously wipe live buffers before freeing; any drain, sync, wipe, context-pop, or context-fatal driver failure poisons the session (`SILEX_GPU_ERR_SESSION_POISONED`) and quarantines allocations without calling `cuMemFree_v2` or `cuCtxDestroy_v2`. In these two backends, `silex_gpu_module_load` loads PTX (`SPIR-V` returns `UNSUPPORTED`; see the Vulkan runtime below; `--emit=spv` writes `<stem>.spv.mlir` + deterministic `<stem>.spv.gpu.json` with `format: "spirv-mlir"`, `mlir_sha256`, `local_size_x`, and `storage_stride_bytes: 8`), `silex_gpu_kernel_get` enforces line-anchored `// silex.abi.v2` signatures and consecutive `.param .u64 arg0..argN`, and `silex_gpu_launch` enforces exact kind, element width, alignment, bounds, block constraints, uniform protection, and non-aliasing slice handles (returning `SILEX_GPU_ERR_UNSUPPORTED` with untouched buffers after validation in `sim.c`). Closing a session or unloading a module cascades retirement to its children.

#### SPIR-V ABI records and the Vulkan 1.2 runtime (M121)

`--emit=spv-bin` embeds one debug record per kernel as an `OpModuleProcessed` string:

```text
silex.spv.abi.v2 <kernel> local_size_x=<n> shared_bytes=<n> args=<list>
```

The list is `none` or comma-separated entries in parameter order: `ro<width>@<space>`, `rw<width>@<space>` or `u64@host`. The compiler adds the records before `spirv-val` runs, so validation and `spirv_sha256` cover them. A slice uses two storage buffer bindings, one for data and one for its length. A scalar uses one. All bindings except the data of an `inout` slice are `NonWritable`.

`runtime/silex_gpu_rt_vk.c` implements host ABI v2 for 64-bit Linux. Compile it with an absolute `SILEX_VULKAN_LOADER_PATH`. It accepts `REAL` mode with `ORDINARY` protection. `SIM` returns `UNSUPPORTED`. Confidential sessions and `silex_gpu_attest` return `ATTESTATION_REQUIRED`. PTX modules return `UNSUPPORTED`. The device must support Vulkan 1.2 with `robustBufferAccess`, `shaderInt8`, `shaderInt16`, `shaderInt64` and `shaderFloat64`.

- **Storage layout:** Each 1, 2, 4 or 8-byte element occupies one 8-byte storage word. Slice byte offsets and buffer sizes count these storage bytes. Elements of 16 or 32 bytes return `UNSUPPORTED`.
- **Module checks:** The runtime compares each record with the entry point, the workgroup size, the descriptor bindings and the `NonWritable` decorations. It does not check the array stride, which the compiler sets to 8. A missing, repeated or inconsistent record gives `MODULE_INVALID`.
- **Launches:** The runtime checks argument kind, element width, offset, bounds, protection and device limits before it submits work. Each slice argument needs its own buffer. `shared_mem_bytes` must be 0, because the module fixes its shared storage.
- **Rejections:** An argument, handle, launch or module check that fails before command recording has no effect on the device. The session remains usable.
- **Preparation faults:** A driver error in an allocation, a transfer or the setup of a launch, up to and including `vkBeginCommandBuffer`, returns `DEVICE_FAULT`. The runtime releases the idle objects, and the session remains usable.
- **Quarantine:** Any failure of `vkEndCommandBuffer`, `vkQueueSubmit` or `vkQueueWaitIdle` fails closed, including the wait in `silex_gpu_stream_sync`. So does any failure in a wipe, from its command pool to its queue wait, and a failed flush of the zeroed launch arguments. The call returns `DEVICE_FAULT`, and later operations on the open session return `SESSION_POISONED`. The runtime makes no more Vulkan calls for that session. It does not destroy the `VkDevice`, its child objects or the parent `VkInstance`, and it keeps the loader handle open until the process exits. Other sessions remain usable.
- **Host trust boundary:** The host must compare the module with a trusted `spirv_sha256` before it loads the module. The records describe the interface. They do not prove what the shader does. The module checks and `robustBufferAccess` do not sandbox an arbitrary shader. The loader, its environment and the Vulkan driver are trusted.

The tests use a mock Vulkan driver that does not interpret SPIR-V. The strict Linux jobs also compile the runtime against `<vulkan/vulkan.h>` and load real `--emit=spv-bin` modules through the mock driver. No test executes a shader on a physical GPU. macOS support is for the mock only.

### PVH uncached MMIO, boot DMA, IGVM v1 SEV-SNP and TDX boot, `pio_*`, `tee_*`, `core.virtq`, and `core.tee` / `std.tee` (M102–M134)

Freestanding `x86_64-unknown-none-elf` PVH/Multiboot2 builds accept repeatable `--boot-mmio <hex_base>:<size>` (`<= 8` disjoint 4 KiB-aligned regions, `<= 512` total pages, no 2 MiB straddle, `[0x0100_0000, 0xFFFF_F000]`) mapped via linker-computed multi-level PDPT/PD/PT tables with `PRESENT | WRITABLE | PWT | PCD | NX` (`0x8000_0000_0000_001b`, assuming standard x86 reset PAT where `PCD|PWT` selects `UC` and VMM-matching non-RAM MMIO addresses) and optional `--boot-dma-shared=<size>` (`4096..=2_097_152`, 4 KiB-aligned, guard-paged zero-initialized `RW | NX`, requiring exact non-refined `fn main(sink root: RootCap, inout dma: MutSlice[u8]@dma_shared, copy dma_phys: u64)`). Freestanding `x86_64-unknown-none-elf --release --emit=exe` additionally accepts `--boot-format=igvm --boot-tee=sev-snp` (emitting pinned IGVM v1 `format_version = 1` with 24 B header + IEEE CRC-32, `SUPPORTED_PLATFORM` SEV-SNP, `GUEST_POLICY = 0x30000`, C-bit 51 W^X identity page tables, `SECRETS`/`CPUID` GPAs inside `[0x0010_0000, 0x0100_0000)`, unmapped stack guard page, accessed-bit GDT + 32-gate 64-bit IDT pointing to a zero-`hlt` GHCB MSR termination stub, and 4 KiB SEV-SNP VMSA at `0xFFFF_FFFF_F000` with `EFER = 0x1D00`, `CR4 = 0x0660`, `CR0 = 0x8001_0033`, `SEV_FEATURES = 1`) or `--boot-tee=tdx` (TDX image with a measured reset page at `0xFFFF_F000`). Both accept the CLI and manifest MMIO/DMA windows that [IGVM shared windows](#igvm-shared-windows-m125) describes, and both reject `pio_*` with `E0604`. `mmio_{read,write}_{u8,u16,u32,u64}` support exhaustive widths (width mask `1..=15`, permission mask `<= 3`) and freestanding `x86_64` `pio_{in,out}_{u8,u16,u32}` lower to fixed compiler-internal `in`/`out` templates under `cap Unsafe` (`E0401` on `@enclave`, `E0604` outside freestanding `x86_64`). Freestanding `x86_64-unknown-none-elf --release` additionally provides parameterless `cap Unsafe`, `@host`-only TEE intrinsics (`tee_vmgexit`, `tee_pvalidate` with bit 31 = `CF` RMP failure, leaf-allowlisted `tee_tdcall` `{1, 3, 4, 6}` with `out.len < 6` pre-check, zero-init `R10`/`R11`, and `RAX != 0` zeroing of `out[0..6]`, and dedicated `tee_tdcall_rtmr_extend(copy rtmr_idx: u64, let digest: Slice[u8]@host) -> u64` executing `TDG.MR.RTMR.EXTEND` leaf `2` with pre-call `rtmr_idx > 3 || digest.len != 48 -> u64::MAX`, entry-block 112 B 16-aligned local tracked in `.stack_sizes` rounded to 64 B, zeroed `R8..R11`, and unconditional 64-byte volatile zeroing on every returning path; **`cap Unsafe` precondition:** caller's freestanding TDX runtime MUST provide a private, identity-mapped stack where VA == GPA; all other targets including `x86_64-unknown-linux-gnu --freestanding` and Cranelift `--dev` reject with `E0604`). `core.virtq` provides linear const-generic `Virtq[const Q]` (`Q` power-of-two `1..=256`) with payload confinement, private RAM bookkeeping, and release/acquire `dma_fence()` ordering. `core.tee` provides freestanding-safe `Unverified*` parsers for AMD SEV-SNP v2/v3 reports, Intel `TDREPORT_STRUCT`, Intel TDX Quote v4, `SXGA` v1 GPU evidence (`parse_gpu_evidence_v1`), and SPDM 1.1 `GET_MEASUREMENTS` reports (`parse_spdm_measurement_report_v1 -> Option[UnverifiedSpdmMeasurementReport]`); `std.tee` provides sealed `VerifiedSevSnpIdentity` (`verify_sev_snp_report_with_vcek`, `verify_sev_snp_report_with_chain`, and generation-tagged `verify_sev_snp_report_with_chain_ex` supporting `SEV_SNP_GEN_MILAN_GENOA = 0u8` and `SEV_SNP_GEN_TURIN = 1u8` with `structVersion = 1`, raw 8-byte `hwID`, `chip_id[8..64] == 0`, `fmcSPL`, and complete direct ASK CRL), sealed `VerifiedTdxIdentity` (`verify_tdx_quote_v4` and mandatory dual-CRL `verify_tdx_quote_v4_with_crls` requiring complete direct PCK + Intermediate CA CRLs plus full QE MRSIGNER/SVN & `TEE_TCB_SVN` policy), and sealed `VerifiedGpuIdentity` (`verify_gpu_evidence_v1` for NVIDIA Hopper 1–5 cert PEM chains, exact leaf `2.23.133.5.4.1` FWID + `chain[1]` SPKI binding, P-384/SHA-384 SPDM signature, and role-bound optional Root & Identity-CA complete direct CRLs).

#### IGVM shared windows (M125)

`--boot-mmio` and `--boot-dma-shared` accept `--boot-format=igvm` with either TEE. The window count, page count, alignment and 2 MiB rules match PVH. An MMIO window can lie anywhere in `[0x0100_0000, 1 << 47)`, and it must not overlap private RAM, the DMA window, a guard page or, under TDX, the reset page at `0xFFFF_F000`. PVH and Multiboot2 windows must end at or below `0xFFFF_F000`. An invalid window, or a layout that needs more than 64 page-table pages, gives `E0609`.

Each window page has a shared leaf entry with `NX`: the C-bit is clear under SEV-SNP, and GPA bit 47 is set under TDX. MMIO entries also set `PCD` and `PWT`. All page tables and all other pages stay private. The pages next to the DMA window are unmapped. The entry stub passes the untagged DMA address and size to `main`.

The image contains no launch directive for a window page, so windows are neither measured nor initialized. PVH zeroes its DMA window. Under IGVM, the host controls the initial DMA contents and can change them at any time. Treat every byte as untrusted. The host must back the DMA range. The guest requests its conversion to shared memory, as described below.

#### IGVM guest conversion and fault handlers (M129)

If the image has a DMA window, the entry stub converts it before it calls `silex_main`:

- **SEV-SNP:** The stub sends one GHCB MSR page state change request (`0x014`) for each 4 KiB page, with the shared operation. The response must be exactly `0x015` with a zero error code and zero reserved bits. Any other response terminates the guest.
- **Intel TDX:** The stub calls `MapGPA` (`0x10001`) on the range with GPA bit 47 set. On a retry status it accepts a next address only if that address is shared, 4 KiB-aligned and inside the remaining range. Three retries in a row without progress can still succeed. A fourth terminates the guest, as does any other status. The total number of calls is also limited.

Conversion does not make the memory trusted. The host can read and change every byte, and it can refuse the request. An image with only MMIO windows makes no conversion request, unless it uses the [SEV-SNP GHCB page](#trapping-mmio-from-an-sev-snp-guest-m132).

Every IGVM image with a shared window has a dedicated fatal handler. Under SEV-SNP, `#VC` (vector 29) requests GHCB termination with `0x001d_2100`. Under TDX, `#VE` (vector 20) calls `ReportFatalError` with `R12 = 20 << 32`. The handlers do not decode, emulate or resume the access, so an ordinary `mmio_*` access that traps ends the guest. The handler bodies do not use the stack, but the IDT entries use `IST = 0`, so the CPU still pushes its exception frame on the current stack. Delivery fails if that stack is not usable.

Private images without a window are byte-identical to the `v2.13.0` images. Tests parse the images, walk their page tables and interpret the emitted entry code with hostile VMM responses. They do not boot the images, and CI has no SEV-SNP or TDX hardware.

#### Trapping MMIO from a TDX guest (M130)

A TDX guest can ask the VMM to perform an MMIO access with these intrinsics, where `uN` is `u8`, `u16`, `u32` or `u64`:

```text
tee_tdx_mmio_read_uN(let r: MmioRegion, copy off: usize, inout out: MutSlice[u64]@host) -> u64
tee_tdx_mmio_write_uN(let r: MmioRegion, copy off: usize, copy v: uN, inout out: MutSlice[u64]@host) -> u64
```

Each call needs `cap Unsafe` and the `x86_64-unknown-none-elf` target with `--release --freestanding`. It executes one `TDG.VP.VMCALL` with the `#VE.RequestMMIO` function (48) and GPA bit 47 set. It does not raise `#VE`.

The region checks match `mmio_*`: a null base, a wrong width or permission, a misaligned address, a wrapped address or a range outside the region traps before the call. The results are:

| Return value | `out[0]` | `out[1]` | Meaning |
|---|---|---|---|
| `u64::MAX` | 0 | 0 | No call was made. `out` has fewer than two words, or the access ends above `1 << 47`. Only words that exist are cleared. |
| Other nonzero value | 0 | 0 | The TDX module rejected the call. |
| 0 | Nonzero VMM status | 0 | The VMM rejected the access. |
| 0 | 0 | Read data, or 0 for a write | The VMM reports success. |

Check the return value and `out[0]` before you use `out[1]`. The VMM controls the status and the data, so validate both. All other words of `out` keep their values.

`mmio_region` does not prove that its base lies in a `--boot-mmio` window. The caller of the `cap Unsafe` operation must ensure that. The intrinsics assume `GPAW == 48`. The Silex TDX entry stub checks this value, and another boot environment must do the same. `core.tee` remains capability-free and does not wrap these intrinsics. A missing capability gives `E0502`, a missing manifest grant gives `E0503`, an output slice outside `@host` gives `E0401`, and any other target or mode gives `E0604`.

#### Trapping MMIO from an SEV-SNP guest (M132, M137)

An SEV-SNP guest can ask the hypervisor to perform an MMIO access with these intrinsics, where `uN` is `u8`, `u16`, `u32` or `u64`:

```text
tee_snp_mmio_read_uN(let r: MmioRegion, copy off: usize, inout out: MutSlice[u64]@host) -> u64
tee_snp_mmio_write_uN(let r: MmioRegion, copy off: usize, copy v: uN, inout out: MutSlice[u64]@host) -> u64
```

The capability, target and region rules match `tee_tdx_mmio_*`. The code exchanges data through the linker symbol `__silex_snp_ghcb` and never reads the page address from the GHCB MSR. `--emit=obj` and `--emit=lib` leave this symbol undefined, and only Silex's IGVM linker is supported. The linker defines the page only for `--boot-tee=sev-snp` with at least one `--boot-mmio` window and an object that refers to it. Any other image gives `E0609` with `undefined external symbol`. Images that do not use the intrinsics have no GHCB page and keep their previous bytes.

Each vCPU has its own page. The symbol names the first one, and an unmapped guard page lies before, between and after the pages. A read-only, measured descriptor gives each vCPU its offset. The processor finds the descriptor through `GS.base`, which the measured VMSA sets. The pages are shared, not executable and not measured. The BSP before `silex_main`, and each AP before its first worker, do these steps in order for their own page:

1. It requires GHCB protocol version 2 in the range that the hypervisor offers, and C-bit position 51.
2. It requires the SEV-SNP hypervisor feature.
3. It converts the page to shared memory. The response must be exactly `0x015` with a zero error code.
4. It clears the page, and then registers its address. The response must return the same address.

After an unexpected reply, the vCPU requests termination with `0x001e_2100` and never continues. An AP that fails does not run a worker or report completion. A failed conversion stops before the first write to the page.

Each call checks `out` first. The reserved range contains all GHCB pages and all guard pages. If the byte range of `out` overflows, or its two result words or any other word overlap the reserved range, the call stores nothing. After those checks, each access writes the page address to the GHCB MSR again before `VMGEXIT`, so a value left by `tee_vmgexit` has no effect. The results are:

| Return value | `out[0]` | `out[1]` | Meaning |
|---|---|---|---|
| `u64::MAX` | 0, or unchanged | 0, or unchanged | No exit was made. `out` is unsuitable, the access ends above `1 << 51`, or it overlaps the reserved range. If `out` overflows or overlaps the reserved range, its words are unchanged. |
| 0 | Nonzero status | Error detail | The hypervisor rejected the access. `out[1]` is not read data. |
| 0 | 0 | Read data, or 0 for a write | The hypervisor reports success. |

The limits are:

- The BSP and `tee_smp_run` workers can call these intrinsics. Interrupt handlers and exception handlers must not, because they would share the page with the code that they interrupt. The compiler does not check this rule.
- Silex does not order accesses to one device from several vCPUs. The holder of `cap Unsafe` must do so.
- `mmio_region` does not prove that its base lies in a `--boot-mmio` window.
- The hypervisor controls the status and the data. A success status does not authenticate a value or prove that a device completed a write.
- The guest clears its data from the page after each exit. The host can keep a copy.

#### Local TDX report (M140)

```text
tee_tdx_get_report(let report_data: Slice[u8]@host, inout out_report: MutSlice[u8]@host) -> u64
```

The call executes `TDG.MR.REPORT` (leaf 4). It needs `cap Unsafe` and the `x86_64-unknown-none-elf` target with `--release --freestanding`. `report_data` must have 64 bytes and `out_report` must have 1,024 bytes. Neither slice needs an alignment. The compiler copies them through private stack buffers with the 64-byte and 1,024-byte alignment that the TDX module requires, and wipes both buffers after each call.

| Return value | `out_report` | Meaning |
|---|---|---|
| `u64::MAX` | Unchanged | `out_report.len` is not 1,024. No call was made. |
| `u64::MAX` | Zero | `report_data.len` is not 64. No call was made. |
| Other nonzero value | Zero | The TDX module rejected the call. |
| 0 | `TDREPORT_STRUCT` | The TDX module reports success. |

`TDX_OPERAND_BUSY` is temporary. If `(status >> 32) == 0x8000_0200`, call the intrinsic again, with a limit on the number of attempts. Treat every other nonzero value as final.

- The stack must be private memory where the virtual address equals the guest physical address. The Silex TDX entry stub provides this. Another boot environment must do the same.
- A `tee_smp_run` worker can call the intrinsic. Its 2,144 bytes of buffer space and a 256-byte reserve count toward the 12,288-byte limit of the worker.
- An object that contains the call refers to `__silex_tdx_report`. Only an image with `--boot-format=igvm --boot-tee=tdx` provides this symbol. Every other image gives `E0609`.
- `core.tee::parse_tdx_tdreport` reads the fields without verification. A remote party cannot check the MAC of a local report. To request a quote for the report, see `tee_tdx_get_quote` below.

#### SEV-SNP guest requests and report channel (M141)

```text
tee_snp_guest_request(inout dma: MutSlice[u8]@dma_shared, copy req_off: usize, copy resp_off: usize, inout out: MutSlice[u64]@host) -> u64
```

The call sends the GHCB exit `SNP_GUEST_REQUEST` (`0x8000_0011`) with a request page and a response page. It needs `cap Unsafe` and the same target as `tee_tdx_get_report`. Both offsets must select a complete 4 KiB-aligned page in `dma`. The pages must differ, and must not overlap the GHCB pages or their guard pages. `out` needs at least two words and must not overlap `dma` or the GHCB range.

| Return value | `out[0]` | `out[1]` | Meaning |
|---|---|---|---|
| `u64::MAX` | 0, or unchanged | 0, or unchanged | No exit was made. If `out` is too short, overflows or overlaps a reserved range or `dma`, its words are unchanged. If only a page is invalid, the first two words are 0. |
| 0 | `SW_EXITINFO1` | `SW_EXITINFO2` | The hypervisor answered. Success requires that both words are 0. |

| `out[1]` | Meaning | Action |
|---|---|---|
| 0 | No error, if `out[0]` is also 0 | Copy the response page to private memory, and open that copy. |
| `2 << 32` (`BUSY`) | The hypervisor asks for a later attempt | Send the identical request page again, with a limit on the number of attempts. |
| `1 << 32` (`INVALID_LEN`) | The hypervisor rejects the length | Do not retry. Call `snp_channel_retire`. Only the extended request below gives this value another meaning. |
| Any other value | Firmware or hypervisor error | Do not retry. Call `snp_channel_retire`. |

An object that contains the call refers to `__silex_snp_guest_req`. The linker provides it only for `--boot-format=igvm --boot-tee=sev-snp` with `--boot-dma-shared` (`E0609` otherwise). A `--boot-mmio` window is not needed. The call uses the GHCB page of the calling vCPU, and shares that page with `tee_snp_mmio_*`. `tee_smp_run` workers cannot use DMA memory and therefore cannot make this call.

`std.tee` builds and checks the messages. `SnpGuestChannel` is linear, so a program must end each channel with `snp_channel_drop`.

```text
snp_channel() -> SnpGuestChannel
snp_channel_init(inout ch: SnpGuestChannel@enclave, inout vmpck: MutSlice[u8]@enclave, copy vmpck_id: u8, copy max_requests: u32, let d: cap Declassify) -> bool
snp_channel_seal_report_request(inout ch: SnpGuestChannel@enclave, let report_data: Slice[u8]@host, copy vmpl: u32, inout req_page: MutSlice[u8]@host, let d: cap Declassify) -> bool
snp_channel_seal_report_request_ex(inout ch: SnpGuestChannel@enclave, let report_data: Slice[u8]@host, copy vmpl: u32, copy key_sel: u8, inout req_page: MutSlice[u8]@host, let d: cap Declassify) -> bool
snp_channel_open_report_response(inout ch: SnpGuestChannel@enclave, let resp_page: Slice[u8]@host, inout out_report: MutSlice[u8]@host, let d: cap Declassify) -> bool
snp_channel_has_pending(let ch: SnpGuestChannel@enclave, let d: cap Declassify) -> bool
snp_channel_is_retired(let ch: SnpGuestChannel@enclave, let d: cap Declassify) -> bool
snp_channel_retire(inout ch: SnpGuestChannel@enclave)
snp_channel_drop(sink ch: SnpGuestChannel@enclave)
```

- **Single handoff.** `snp_channel_init` needs a 32-byte VMPCK that has never encrypted a message, because every channel starts at sequence number 1. It wipes `vmpck` on every return. Take the key with `tee_snp_take_vmpck` (see below), and call `snp_channel_init` only if that call returned `true`. Since `v2.19.0`, `snp_channel_init` rejects an all-zero 32-byte VMPCK in constant time and retires the channel. This finds only a missing key, not a weak or reused one. The caller must ensure that each key reaches exactly one channel and that no other copy is used. The compiler cannot check this rule.
- `vmpck_id` is 0 to 3. `max_requests` is 1 to 8,388,608. Later requests retire the channel. An invalid argument also retires a new channel.
- A sealed request has type 5, an odd sequence number, the 64 bytes of `report_data`, the VMPL (0 to 3) and `KEY_SEL`. `snp_channel_seal_report_request` always uses `SNP_KEY_SEL_VCEK` (1). `snp_channel_seal_report_request_ex` also accepts `SNP_KEY_SEL_VLEK` (2). Any other value returns `false`, clears the page and leaves a ready channel ready.
- Only one request can be pending. A second seal returns `false` and changes neither the page nor the channel. Other failures clear a page of 4,096 bytes.
- `snp_channel_open_report_response` needs a 4,096-byte page and a 1,184-byte output. It checks the header, the next even sequence number, the authentication tag, the firmware status, the report size, the VMPL, the report data and the `SIGNING_KEY` field of the report. That field must be 0 for a VCEK request and 1 for a VLEK request. On any failure it retires the channel and clears a 1,184-byte output.
- A successful open does not verify the signature of the report. Use `verify_sev_snp_report_with_chain_ex` for a VCEK report and `verify_sev_snp_report_with_vlek_chain` for a VLEK report. Both functions and `core.tee::parse_sev_snp_report` accept only `VMPL == 0`, so request VMPL 0 if Silex must verify the report.

The seal and open calls fit the default 16,384-byte stack limit only with a small caller. For a complete exchange in a guest, set a larger `--max-stack-bytes`, which also sets the size of the boot stack.

The checks interpret emitted guest instructions, compare the messages with OpenSSL 3, and use synthetic reports and certificates. No SEV-SNP or TDX hardware produced a report in these tests.

#### SEV-SNP message key from the secrets page (M144)

```text
tee_snp_take_vmpck(copy vmpck_id: u8, inout dst: MutSlice[u8]@enclave) -> bool
```

The call moves the 32-byte VMPCK `vmpck_id` (0 to 3) from the SEV-SNP secrets page to `dst`. It needs `cap Unsafe` and the same target as `tee_tdx_get_report`.

| Condition | Result | `dst` | Secrets page |
|---|---|---|---|
| `dst.len` is not 32, or `dst` wraps or overlaps the secrets page | `false` | Unchanged | Not read |
| `vmpck_id` is above 3, the page version is not 2 to 5, or `IMI_EN` is set | `false` | Zero | Unchanged |
| The slot is all zero, for example after an earlier call | `false` | Zero | Unchanged |
| Otherwise | `true` | The key | The slot is zero. The other slots are unchanged. |

- **Use it at startup.** Call it on the boot vCPU before the program starts other work, and pass the key directly to `snp_channel_init`. The compiler rejects the call in a `tee_smp_run` worker, also through a helper function (`E0604`).
- **`cap Unsafe` is the boundary.** The holder can still build an `mmio_region` that covers the secrets page. Such code can read or restore a key, and Silex does not prevent it.
- **Register residue.** The key passes through CPU registers. The call wipes the slot, but it does not clear registers, and the compiler can spill a register to the private stack. Private guest memory and the VMSA are encrypted, but later code in the guest could read such a copy.
- An object that contains the call refers to `__silex_snp_secrets`, even if the call is in a function or branch that never runs. Only `--boot-format=igvm --boot-tee=sev-snp` provides the symbol (`E0609` otherwise). The reference also makes the secrets page writable in the page tables. In every other image the page stays read-only. It is never executable.

#### SEV-SNP derived keys (M149)

```text
snp_channel_seal_key_request(inout ch: SnpGuestChannel@enclave, copy key_root: u32, copy guest_field_select: u64, copy vmpl: u32, copy guest_svn: u32, copy tcb_version: u64, inout req_page: MutSlice[u8]@host, let d: cap Declassify) -> bool
snp_channel_open_key_response(inout ch: SnpGuestChannel@enclave, let resp_page: Slice[u8]@host, inout out_key: MutSlice[u8]@enclave, let d: cap Declassify) -> bool
```

These functions of `std.tee` exchange `MSG_KEY_REQ` (type 3) and `MSG_KEY_RSP` (type 4) on the channel that also carries report requests. Send the sealed page with `tee_snp_guest_request` (`0x8000_0011`), and not with the extended request.

| `key_root` | Value | Root of the derived key |
|---|---:|---|
| `SNP_KEY_ROOT_VMRK` | 1 | VM root key |
| `SNP_KEY_ROOT_VCEK` | 2 | Chip key |
| `SNP_KEY_ROOT_VLEK` | 4 | Key of the cloud provider |

| `guest_field_select` bit | Value | Rule |
|---|---:|---|
| `SNP_GUEST_FIELD_POLICY` | 1 | Required |
| `SNP_GUEST_FIELD_IMAGE_ID` | 2 | Optional |
| `SNP_GUEST_FIELD_FAMILY_ID` | 4 | Optional |
| `SNP_GUEST_FIELD_MEASUREMENT` | 8 | Required |
| `SNP_GUEST_FIELD_GUEST_SVN` | 16 | Optional. Without it, `guest_svn` must be 0. |
| `SNP_GUEST_FIELD_TCB_VERSION` | 32 | Optional. With it, `tcb_version` must not be 0. Without it, `tcb_version` must be 0. |

- `vmpl` is 0 to 3. Any other root, field bit or value returns `false`, clears a page of 4,096 bytes, and leaves a ready channel ready. The sequence number, `max_requests` and pending rules are those of a report request.
- `snp_channel_open_key_response` needs a 4,096-byte private copy of the response page and a 32-byte `out_key`. It reads only the first 160 bytes. It checks the complete header, the expected sequence number and the tag. The status, the 28 reserved bytes and a nonzero key come next.
- On any failure it clears `out_key` and retires the channel. This includes a response of the other type, a replayed response, and the authenticated firmware errors `0x16` (`INVALID_PARAM`) and `0x27` (`INVALID_KEY`). The VMPCK is then lost until the next launch, because `tee_snp_take_vmpck` cannot take it again.
- Only message version 1 is supported.
- Do not use the key directly as a data key. Derive one key for each purpose with `hkdf_extract_sha256` and `hkdf_expand_sha256`, and encrypt with an `_enclave` AEAD function. Then clear the derived key with `secure_zero`.

The [security architecture](SECURITY_ARCHITECTURE.md) explains what each root and field does and does not prove. Tests use synthetic keys and responses that OpenSSL 3 sealed. No AMD firmware has answered a key request.

#### Extended SEV-SNP guest request and certificates (M145)

```text
tee_snp_extended_guest_request(inout dma: MutSlice[u8]@dma_shared, copy req_offset: usize, copy resp_offset: usize, copy certs_offset: usize, copy certs_pages: usize, inout out: MutSlice[u64]@host) -> u64
```

The call sends the GHCB exit `SNP_EXTENDED_GUEST_REQUEST` (`0x8000_0012`). It follows the rules of `tee_snp_guest_request`, with these differences:

- `out` needs at least three words.
- `certs_offset` selects 1 to 512 complete pages for the certificate table. This range must be 4 KiB-aligned, inside `dma`, and separate from the request page, the response page and the GHCB pages. Ranges can touch.
- A return value of `u64::MAX` means that no exit was made. If `out` is valid but a page is not, the first three words are 0.
- After a return value of 0, `out[0]` is `SW_EXITINFO1`, which holds the address of the request page. It is not a status. `out[1]` is `SW_EXITINFO2`. `out[2]` is the required page count, or 0 unless `out[1]` is exactly `1 << 32`.

| `out[1]` | Meaning | Action |
|---|---|---|
| 0 | No error | Copy the response and the certificates to private memory once, and use only that copy. |
| `1 << 32` (`ENOSPC`) | The certificate range is too small | Send the identical request page again with more certificate pages. |
| `2 << 32` (`BUSY`) | The hypervisor asks for a later attempt | Send the identical request page again, with a limit on the number of attempts. |
| Any other value | Firmware or hypervisor error | Do not retry. Call `snp_channel_retire`. |

The `ENOSPC` rule applies only to `0x8000_0012`. The channel stays pending, and the following rules apply:

- Never seal the request again. A new seal would use another sequence number.
- The host supplies `out[2]`. Accept it only if it is larger than the previous `certs_pages`, at most 512, and fits in the DMA window.
- Limit the number of attempts. You can also send the same page with `tee_snp_guest_request`, and get the certificates another way.
- For `tee_snp_guest_request` (`0x8000_0011`), `1 << 32` still means `INVALID_LEN` and is final.

The linker symbol is `__silex_snp_guest_req`, with the same conditions as for `tee_snp_guest_request`. `tee_smp_run` workers cannot make this call.

```text
struct SnpCertSpan { offset: usize, len: usize }
struct UnverifiedSnpCertTable { vcek, vlek, ask, ark, crl: Option[SnpCertSpan], entry_count: usize }
parse_snp_cert_table(let raw: Slice[u8]) -> Option[UnverifiedSnpCertTable]
```

`core.tee::parse_snp_cert_table` needs no capability. Clear the certificate range before the request, because the host can write only a 24-byte terminator. Then parse a private copy.

- `raw` has 24 to 2,097,152 bytes. The table has at most 15 entries of 24 bytes and then an all-zero entry.
- GUIDs use the RFC 4122 byte order. The mixed-endian form of a known GUID counts as unknown.
- Each entry needs a nonzero length and a range after the table and inside `raw`. Two entries must not overlap or have the same GUID. These rules also apply to unknown GUIDs, which are then ignored.
- The spans are unverified. The `ark` span comes from the host. Never pass it as the trusted root. Pin the ARK in the caller.

#### SEV-SNP reports signed with a VLEK (M145)

```text
verify_sev_snp_report_with_vlek_chain(let raw_report: Slice[u8], let vlek_der: Slice[u8], let asvk_der: Slice[u8], let trusted_ark_der: Slice[u8], let asvk_crl_der: Slice[u8], copy now_utc_secs: u64, copy expected_generation: u8, let expected_csp_id: Slice[u8], let expected_report_data: Slice[u8], let expected_measurement: Slice[u8], copy min_tcb: u64) -> Option[VerifiedSevSnpVlekIdentity]
```

`std.tee` verifies the ARK, ASVK and VLEK chain, the report signature and the policy offline:

- `expected_generation` must be `SEV_SNP_GEN_MILAN_GENOA`. Turin and unknown values are rejected.
- `asvk_crl_der` is mandatory. It must be a complete CRL that the ARK signed, be current at `now_utc_secs`, and not list the ASVK.
- The report must name the VLEK in `SIGNING_KEY`. The VLEK certificate must match the reported TCB. It must have exactly one `csp_id` (OID `1.3.6.1.4.1.3704.1.5`) that equals `expected_csp_id`, which has 1 to 64 printable ASCII characters. It must not have a `hwID`.
- `expected_report_data` has 64 bytes and `expected_measurement` has 48 bytes. Both must match. An empty value is rejected.
- The rules of `parse_sev_snp_report` also apply, including `VMPL == 0`.

`VerifiedSevSnpVlekIdentity` is sealed and is a different type from `VerifiedSevSnpIdentity`. It has no chip ID, because a VLEK identifies a cloud provider and not a chip. Read it with the `verified_snp_vlek_*` accessors: `version`, `guest_svn`, `policy`, `reported_tcb`, `launch_mit_vector`, `current_mit_vector`, `measurement` and `report_data`.

The VCEK chain functions reject a VLEK report and a certificate with a `csp_id`. `verify_sev_snp_report_with_vcek` takes a pinned key and does not check `SIGNING_KEY`.

#### SEV-SNP reports with a certificate table (M153)

```text
verify_sev_snp_report_with_cert_table(let raw_report: Slice[u8], let cert_table: Slice[u8], let trusted_ark_der: Slice[u8], let ask_crl_der: Slice[u8], copy now_utc_secs: u64, copy expected_generation: u8, let expected_report_data: Slice[u8], let expected_measurement: Slice[u8], copy min_tcb: u64) -> Option[VerifiedSevSnpIdentity]
verify_sev_snp_report_with_vlek_cert_table(let raw_report: Slice[u8], let cert_table: Slice[u8], let trusted_ark_der: Slice[u8], let asvk_crl_der: Slice[u8], copy now_utc_secs: u64, copy expected_generation: u8, let expected_csp_id: Slice[u8], let expected_report_data: Slice[u8], let expected_measurement: Slice[u8], copy min_tcb: u64) -> Option[VerifiedSevSnpVlekIdentity]
```

These functions of `std.tee` parse the table with `parse_snp_cert_table`, and then call `verify_sev_snp_report_with_chain_ex` or `verify_sev_snp_report_with_vlek_chain`. All rules of those functions apply.

- `cert_table` is a private copy of the certificate pages. `@dma_shared` memory gives `E0414`.
- The table must have an `ask` entry and the leaf for the function: `vcek` for the first and `vlek` for the second. The `ask` entry holds the ASVK for a VLEK. A table with the other leaf too is rejected.
- The selected leaf (VCEK or VLEK) and its issuer (ASK or ASVK) must each be one DER value of 1 to 8,192 bytes without trailing bytes. PEM is rejected for these two entries.
- For the `ark` and `crl` entries of the host, the functions check only that the spans are not empty, are in bounds and do not overlap. They ignore the contents, which need not be DER. Trust comes only from `trusted_ark_der` and the CRL of the caller.
- An entry with an unknown vendor GUID gets the same span checks and can contain opaque data.
- The CRL is mandatory in both functions. To accept an ASK without a revocation check, you must call `verify_sev_snp_report_with_chain_ex` directly.
- Get the ARK, the CRL, the time, the generation, the measurement, the TCB floor and the `csp_id` from the policy of the verifier, never from the host. Put a fresh challenge in `expected_report_data`.

| Target | Measure | Maximum |
|---|---|---:|
| `--dev` and `--release` on a host, and a freestanding PVH image | Call chain that the compiler estimates | 48,128 B |
| Freestanding `x86_64-unknown-none-elf --release` | Sum of the ELF `.stack_sizes` records that Clang wrote | 65,536 B |

The two measures differ because Clang adds spills and alignment. Give a freestanding guest a stack for the larger one.

**Test limits:** The unmodified SEV-SNP guest compiles with the production `aes256_gcm_seal`. The deterministic interpreter has an instruction limit, so it runs a second build in which an AES-GCM stub checks its inputs and returns the answer that OpenSSL 3 computed. A host process then replays the exchange on both backends with the production cryptography and passes the captured pages to the certificate-table verifiers. The test does this once for a VCEK and once for a VLEK. No single guest image runs the request and the verification, and no physical SEV-SNP hardware was used.

#### Stricter evidence checks (M150)

| Evidence | Rejected since `v2.19.0` |
|---|---|
| SEV-SNP report `FLAGS` in all chain verifiers | A reserved bit (5 to 31) |
| SEV-SNP report with a VCEK signature | `MASK_CHIP_KEY` (bit 1), or a `chip_id` that is all zero |
| Blackwell `DiceTcbInfo` | `flagsMask` `[10]` without `flags` `[7]`, or without all of the bits 1, 2 and 3 |
| Blackwell certificate chain | `MultiTcbInfoComp` (`2.23.133.5.4.8`) in any of the five certificates |
| SPDM opaque data | An entry 34 that is repeated, does not have two bytes, or has a value above 2 |

Two older rules now have their own tests. The verifiers reject an empty, negative or non-minimal DER `INTEGER` in a certificate extension, for example `80`, `FF`, `00 00` or `00 7F`, and a repeated or misplaced field in `DiceTcbInfo`.

`AUTHOR_KEY_EN` (bit 0) stays valid. The VLEK verifier accepts `MASK_CHIP_KEY`, because its result has no chip ID. `verify_sev_snp_report_with_vcek` takes a pinned key and does not check `FLAGS`. A `DiceTcbInfo` without `flags` or `flagsMask` stays valid, because some GB100 leaf certificates omit both. The verifiers still accept report versions 2, 3 and 5, and version 2 is not valid for Turin.

#### TDX GetQuote (M146)

```text
tee_tdx_get_quote(inout dma: MutSlice[u8]@dma_shared, copy buf_offset: usize, copy buf_size: usize, inout out: MutSlice[u64]@host) -> u64
```

The call submits `TDG.VP.VMCALL<GetQuote>` (`0x10002`) for a buffer in shared memory. It needs `cap Unsafe` and the same target as `tee_tdx_get_report`. The buffer must be 4 KiB-aligned and lie in `dma`. `buf_size` is a multiple of 4,096 from 4,096 to 2,097,152. QEMU's quote bridge currently accepts at most 128 KiB, so use a smaller buffer there. `out` needs at least one word and must not overlap `dma`.

| Return value | `out[0]` | Meaning |
|---|---|---|
| `u64::MAX` | Unchanged | `out` is empty, wraps or overlaps `dma`. No call was made. |
| `u64::MAX` | `u64::MAX` | The buffer is invalid. No call was made. |
| Other nonzero value | `u64::MAX` | The TDX module rejected the call. |
| 0 | Host status | The host answered. Only 0 means that it accepted the request. |

An object that contains the call refers to `__silex_tdx_get_quote`. The linker provides it only for `--boot-format=igvm --boot-tee=tdx` with `--boot-dma-shared` (`E0609` otherwise). `tee_smp_run` workers cannot make this call.

```text
struct TdxGetQuoteHeader { status: u64, in_len: u32, out_len: u32 }
encode_tdx_get_quote_header(copy in_len: u32, inout hdr: MutSlice[u8]) -> bool
parse_tdx_get_quote_header(let buf: Slice[u8]) -> Option[TdxGetQuoteHeader]
```

The two `core.tee` functions need no capability. The buffer starts with a 24-byte little-endian header. The request data follows it, and the quote later replaces the request data.

- `encode_tdx_get_quote_header` needs `hdr.len >= 24` and an `in_len` from 1,024 to 2,097,128. If only `in_len` is invalid, it clears the header.
- `parse_tdx_get_quote_header` takes the header with the rest of the buffer, 24 to 2,097,152 bytes, and requires version 1. For status 0, `out_len` must be nonzero and fit after the header. For any other status, the returned `out_len` is 0.

The host can complete the request after the call returns, so poll in two stages:

1. If the return value and `out[0]` are both 0, the host owns the buffer. Do not write to it.
2. Copy the 24-byte header to private memory and parse it, with a limit on the number of attempts. Continue only while the result is `Some` with `TDX_GET_QUOTE_STATUS_IN_FLIGHT`. `None` ends this stage, because a successful quote does not fit in 24 bytes.
3. Copy the complete buffer to private memory once, and parse that copy. Use `buf[24..24 + out_len]` of the copy only if the status is 0.
4. Reuse the buffer only after a valid success, or after status `0x8000_0000_0000_0000` or `0x8000_0000_0000_0001`. After a timeout, `None`, an unknown status or a status that is still in flight, do not use the buffer again until the guest stops. The host could still write to it.

The quote is unverified. Pass it to `verify_tdx_quote_v5_with_pcs` or the v4 function with the report data that you requested.

The tests for M144 to M146 run the emitted guest code on an instruction interpreter and use synthetic certificates and reports that OpenSSL 3 signed. They did not run on SEV-SNP or TDX hardware.

#### Intel TDX Quote v5 (M133, M138, M142)

`parse_tdx_quote_v5` returns `Option[UnverifiedTdxQuoteV5]`. It accepts version 5, ECDSA P-256 quotes with one of two body descriptors: type 2 with 584 bytes (TD 1.0) or type 3 with 648 bytes (TD 1.5). All other pairs are rejected, including `body_type = 4`. Each length must match exactly, so one trailing byte is an error. A debug TD is rejected. `tee_tcb_svn_2` and `mrservicetd` are `Option::None` for a TD 1.0 body.

`verify_tdx_quote_v5_with_pcs` takes the arguments of the v4 function and two policy arguments. It returns a sealed `VerifiedTdxPcsIdentityV5` and applies these rules:

- The quote signature covers the header, the descriptor and the body: 638 bytes for TD 1.0 and 702 bytes for TD 1.5.
- `require_td15 = true` rejects a TD 1.0 quote.
- `expected_mrservicetd` must have 0 or 48 bytes. With 48 bytes, the quote must have a TD 1.5 body with an equal value. An empty slice rejects a nonzero TD 1.5 value. It accepts a TD 1.0 quote, which cannot report a service TD. To prove that there is no service TD, also set `require_td15 = true`.
- `MIGRATABLE` (bit 29 of the TD attributes) must be clear. SEAM attributes and the low eight TD attribute bits must also be zero.
- For TD 1.5, the signed TCB levels must give `UpToDate` for the launch SVN and for the current SVN. One stale SVN is enough to reject the quote.
- The second byte of each SVN is the TDX module version. The two versions can differ after a TD-preserving update. The current version must not be lower than the launch version. For equal versions, the current module SVN must not be lower. Bytes 2 to 15 of the current SVN must never be lower than the launch bytes. A newer version can restart its SVN at 0, so `(1, 5)` to `(2, 0)` is valid.
- Each nonzero version is checked against the entry with the same uppercase `TDX_XX` ID in the signed `tdxModuleIdentities`. The entry must occur exactly once, and must match the signer and the attributes. Version 0 is checked only against `tdxModule`. A `TDX_00` entry is ignored.
- Intel's verification library reports `TD_RELAUNCH_ADVISED` for an `OutOfDate` launch module and an `UpToDate` current module. This function rejects that quote.

`launch_tdx_module_version()`, `current_tdx_module_version()` and `tdx_module_updated()` on the verified identity report the two versions and whether either of the first two SVN bytes changed. For TD 1.0, the versions are equal and the last result is `false`.

`verify_tdx_quote_v5_with_pcs_ex` takes the same arguments and a final `copy allow_td_relaunch_advised: bool`. It returns `Option[TdxPcsAppraisalV5]`:

```text
enum TdxPcsAppraisalV5 { UpToDate(VerifiedTdxPcsIdentityV5), RelaunchAdvised(VerifiedTdxPcsRelaunchIdentityV5) }
```

- `UpToDate` has the same conditions as `verify_tdx_quote_v5_with_pcs`.
- `RelaunchAdvised` needs `allow_td_relaunch_advised = true`, a TD 1.5 quote, an `OutOfDate` launch TCB, an `UpToDate` current TCB, and two different SVNs. All other rules of the verifier still apply. A `Revoked` launch TCB is always rejected.
- With `false`, or for a TD 1.0 quote, the function never returns `RelaunchAdvised`.
- `VerifiedTdxPcsRelaunchIdentityV5` is sealed and is a different type from `VerifiedTdxPcsIdentityV5`. It has the same three version methods and its own `verified_tdx_v5_relaunch_*` accessors.
- The signed collateral does not limit how old an `OutOfDate` launch TCB can be. Compare `verified_tdx_v5_relaunch_tee_tcb_svn` with a minimum launch SVN from your own policy. Byte 1 is the module version. Byte 0 is the SVN within that version, so compare it only between equal versions.

The caller must supply an authentic root, current collateral and CRLs, a correct time and a minimum evaluation number. The verifier does not use the network. Tests use synthetic signed fixtures, not quotes from Intel hardware.

#### Multiple vCPUs in an IGVM image (M134, M136)

`--boot-vcpus=<1..64>` sets the vCPU count for `--boot-format=igvm`. The default is 1, which gives the same bytes as an image built without the option. An invalid value gives `E0604`. A layout that exceeds the memory or page-table limits gives `E0609` and writes no image.

The count is a measured constant. The image has no host parameter page. For more than one vCPU:

- The BSP claims a private word with `lock bts` before it uses shared memory. If a second BSP enters, it terminates with `0x001f_2100` under SEV-SNP or `R12 = 31 << 32` under TDX.
- Each AP has a private 16 KiB stack above an unmapped guard page. It never runs `silex_main`. In an image without `tee_smp_run` it parks in a `pause` loop. In an SEV-SNP image that calls `tee_snp_mmio_*`, it first initializes its own GHCB page.
- Under SEV-SNP, the image has one measured `VP_CONTEXT` for each vCPU. Each one uses `gpa = 0xFFFF_FFFF_F000`, which QEMU/KVM requires.
- Under TDX, every vCPU checks `TDG.VP.INFO`. A `NUM_VCPUS` value different from the measured count, or an index outside the range, ends in `ReportFatalError`.

The image format targets the QEMU/KVM IGVM loader. Other loaders can reject several contexts at one address.

Private IGVM images, and images with shared windows, keep their `v2.15.0` bytes if they use neither `tee_smp_run` nor `tee_snp_mmio_*`. SEV-SNP images that call `tee_snp_mmio_*` have different bytes and a different launch measurement in `v2.16.0`, because M137 adds a GHCB descriptor for each vCPU and the `ghcb_init` boot routine.

`tee_smp_run` runs a worker on every vCPU:

```text
tee_smp_run(let u: cap Unsafe, let input: Slice[u8]@host, inout output: MutSlice[u8]@host, worker)
fn worker(let u: cap Unsafe, copy id: u32, copy n: u32, let input: Slice[u8]@host, inout chunk: MutSlice[u8]@host)
```

- `worker` names a module function with exactly this signature. It cannot be generic, exported, external or refined (`E0202`).
- For `n` vCPUs and an output of `L` bytes, each vCPU gets `L / n` bytes, and the first `L % n` vCPUs get one more. The parts are adjacent, in vCPU order, and do not overlap. Every vCPU runs the worker once for each call, even if its part is empty. All workers read the same `input`.
- The BSP runs part 0 and then waits for every AP. The call has no time limit. If the host stops an AP, or the AP ends in an error, the BSP waits forever and does not use an incomplete result.
- A dispatch has no rollback. If an AP fails GHCB initialization, it requests termination, never runs its worker and never continues, even if the host ignores the request. The host can also leave an AP unscheduled. In both cases, the BSP and the healthy APs can still finish their parts, including all memory and MMIO writes, before the BSP stalls at the join. Devices and shared memory can therefore show a partial dispatch. Do not treat a visible worker effect as proof that the dispatch completed.
- At run time, a call on a vCPU other than the BSP or during another dispatch executes `ud2`.
- A worker and the functions that it calls cannot dispatch again or use DMA, atomics, port I/O, or external functions (`E0604`). `E0606` applies above 12,288 bytes of stack for that call chain, whatever `--max-stack-bytes` says. It also applies if the object has no stack record for one of these functions.
- `input` and `output` must be separate `@host` memory (`E0401`, `E0203`). DMA taint passes from the input through the worker to the output. A dispatch under a secret condition gives `E0412`.
- The feature needs `x86_64-unknown-none-elf`, `--freestanding` and `--release` (`E0604`). The linker provides the private `__silex_smp_state` page only in an IGVM image.

The BSP publishes each dispatch with a release store and reads each completion with an acquire load. When `silex_main` returns, the APs park. An error or a fault never publishes this normal shutdown.

The checks for M132, M134, M136 and M137 parse the images and interpret the emitted instructions with synthetic host replies and vCPU interleavings. The interpreter models only the instructions, memory states and calls that these images use. It runs vCPUs one instruction at a time and does not model weak memory ordering, so a separate check compares the atomic orderings in the LLVM IR and MLIR. This is not a hardware test, and CI does not boot SEV-SNP or TDX guests.

#### Confidential CUDA activation (M124)

`silex_gpu_session_activate_confidential(session, policy)` turns an attest-only `REAL+CONFIDENTIAL` session into a compute session. The CUDA runtime supports it only if you compile it with `SILEX_NVML_PATH` and `SILEX_GPU_CUDA_ENABLE_CONFIDENTIAL_COMPUTE` and link the object built from `runtime/silex_gpu_cc_verifier.sx`. Otherwise, and in the simulator and the Vulkan runtime, confidential compute stays unavailable.

`silex_gpu_cc_policy_t` holds the evidence profile (Hopper v2 or Blackwell v1), the pinned root, the edge CRLs, the edge mask, a mandatory clock floor `min_utc_secs`, the expected FWID and the expected measurement-record digest. Hopper needs one to four CRLs that match the mask, and the mask must include the root edge. Blackwell needs exactly two CRLs, root first, and a zero mask. Invalid fields give `INVALID_ARG`.

The runtime copies the policy inputs, reads the system clock, and generates a 32-byte nonce from the system CSPRNG. It checks the confidential computing mode, the ready state, that MIG is disabled, and that CUDA and NVML report the same UUID. It then collects evidence and calls the verifier. Only accepted evidence leads to a CUDA context. The runtime repeats the device checks after it creates the context and compares the UUID and PCI address with the first values. On a mismatch it destroys the context and returns `ATTESTATION_REQUIRED`. The maximum call chain stack of the verifier is 57,728 bytes on both backends.

After activation, buffers and host transfers must carry the confidential label (`PROTECTION_MISMATCH` otherwise). A context-fatal CUDA error, a failed context pop or destroy, or a failed wipe quarantines every confidential session in the process. Their compute calls return `SESSION_POISONED`. A healthy session can still close, which wipes and frees its memory. Tests use mock CUDA and NVML libraries, not a physical GPU.

#### Full-edge GPU revocation (M120)

`std.tee::verify_gpu_evidence_v2` checks the same `SXGA` v1 evidence with SPDM 1.1 as `verify_gpu_evidence_v1`, with an explicit revocation policy. It returns `Option[VerifiedGpuIdentityV2]`. `std.crypto.x509::x509_attest_gpu_pem_chain_v2` provides the certificate and CRL checks.

The chain has 2 to 5 certificates, with the leaf at index 0. Bit `i` of `required_edge_mask` selects the edge where certificate `i + 1` issues certificate `i`. The bit for the root edge must be set. Bits outside the chain are rejected. For a chain of five certificates, `0b1000` selects only the root edge, `0b1100` also selects the next edge, and `0b1111` selects every edge.

`edge_crls_der` contains one complete direct DER CRL for each selected edge, in order from the root to the leaf, with no other bytes. Each CRL can have at most 65,536 bytes, and the total can have at most 262,144 bytes. The issuer of each selected edge must have the `cRLSign` key usage. A missing, extra, reordered, expired or incorrectly signed CRL, or a revoked certificate, gives `None`.

The identity records the selected edges. `covered_edge_mask()` returns the mask, and `all_edges_covered()` is true only if every edge had a CRL. Edges outside the mask are not checked for revocation. A device chain whose issuing certificate lacks `cRLSign` cannot cover that edge. `unverified_device_ordinal()` is not authenticated.

The maximum call chain stack is 56,592 bytes on both backends. Blackwell `DiceTcbInfo` chains still use `verify_blackwell_gpu_evidence_v1`.

### AVX-VNNI-INT8 profile (M122)

`--cpu-profile=x86-64-vnni-int8` targets `x86_64-unknown-linux-gnu` release builds. It includes the x86-64-v3 instruction set and lowers `simd_dot_acc_i8x16` and `simd_dot_acc_q4x16` to the 128-bit `vpdpbssd` instruction. Results match the other profiles. Other targets, `--dev`, freestanding output and boot images give `E0604`. A Clang version below 16 gives `E0603`.

Each hosted executable calls a startup guard before it enters the sandbox and before user code. The guard is compiled for baseline x86-64. It checks the maximum CPUID leaf, OSXSAVE before `XGETBV`, the XMM and YMM state bits, the x86-64-v3 features, the maximum leaf 7 subleaf, and leaf 7 subleaf 1 EDX bit 4. If a check fails, the guard writes a message and exits with code 126.

The startup flags in the executable record the profile in bit `1 << 12`. `silexc verify --cpu-profile=x86-64-vnni-int8` compares that bit and the guard call with the requested profile and gives `E0607` for a mismatch. Object and library output has no guard. Tests check the instruction by cross-target disassembly and the guard with simulated CPUID values, not on a physical AVX-VNNI-INT8 CPU.

### AVX-512 VNNI profile (M126)

`--cpu-profile=x86-64-avx512-vnni` targets `x86_64-unknown-linux-gnu` release builds. It lowers `simd_dot_acc_i8x16` and `simd_dot_acc_q4x16` to the 128-bit EVEX form of `vpdpbusd`. That instruction multiplies unsigned by signed bytes, so the compiler adds 128 to each byte of the first operand and subtracts the dot product with 128. All sums wrap modulo 2^32, and results match the other profiles. Other targets, `--dev`, freestanding output and boot images give `E0604`. A Clang version below 18 gives `E0603`.

The startup guard is compiled for baseline x86-64 and runs before the sandbox and user code. It requires the x86-64-v3 features, AVX512F, AVX512DQ, AVX512BW, AVX512VL and AVX512_VNNI. It executes `XGETBV` only after every CPUID check passes, including OSXSAVE, and then requires all bits of XCR0 mask `0xE6` (XMM, YMM, opmask and both ZMM states). If a check fails, the guard writes a message and exits with code 126.

The startup flags record the profile in bit `1 << 13`, and `silexc verify` gives `E0607` for a mismatch. Object and library output has no guard. Tests run the emitted LLVM IR with a portable model of `vpdpbusd`, check the machine code by cross-target disassembly and check the guard with simulated CPUID and XCR0 values. They do not use a physical AVX-512 VNNI CPU.

### GPU workgroup storage

Declare a fixed primitive array with `var tile: [f32; 64] @gpu_shared;` at the top level of a kernel. Only the compiler can initialize the array. Each workgroup has its own copy. Threads clear the allocation, including padding, before the first user instruction. A barrier separates the clear from the body. At exit, all threads synchronize and clear the allocation with volatile stores. The default limit per kernel is 49152 bytes. The root manifest can set `max_shared_bytes` under `[gpu]` up to 98304.

`gpu_barrier()` synchronizes shared storage within one workgroup. All threads must reach the same barrier. The compiler checks shared reads and writes between barriers and checks global reads and writes across the entire launch. Use a thread index for a shared tile and a global index of the form `gpu_block_id_x() * gpu_block_dim_x() + gpu_thread_id_x()` for global output. Guard slice accesses with a length check before synchronization. A possible trap in only some lanes can prevent the others from reaching a barrier.

`gpu_warp_shuffle_xor_f32(value, mask)` exchanges values with lane `lane ^ mask` in each group of 32 threads. Use a uniform constant mask below 32 and a constant block size divisible by 32. The SPIR-V backend rejects shuffle when it cannot guarantee this subgroup size. `gpu_mma_f16_f32(a, b, acc)` adds eight products of half-precision lanes to a single-precision accumulator in lane order. Each half-precision product is exactly representable in single precision before accumulation.

### Local verification cache

`silexc check` accepts `--cache-dir PATH`, `--cache-dir=PATH`, `--no-cache` and `--stats`. The explicit path takes precedence over `SILEX_CACHE_DIR`. Under `--locked` only an explicit path enables caching. With no active path or with `--no-cache`, the compiler verifies cold. With `--stats`, stderr contains one status line, `cache: disabled`, `cache: miss` or `cache: hit`. Diagnostic formats share a key.

Admission reads the manifest, lock and module closure before lookup. The SHA-256 key includes their bytes, relative source paths, both embedded libraries, compiler build fingerprint, target layout, package mode, lock mode, freestanding mode and stack limit. A miss verifies the same parsed snapshot. Only a clean pass can publish a record. The compiler creates private directories (0700) and files (0600). A directory that fails validation disables caching. An invalid entry forces verification and stays in place. Remove that entry manually to permit a new record.

Use only a local directory under your control. A process with the same credentials can forge a pass. Never use a hit as release, CI or audit evidence. Use `--no-cache` for those checks. Build, test and inspect always run full verification and never use these records.

### Local Clang object cache

Run `silexc build app.sx --release --emit=obj,lib --out out --cache-dir cache --stats`. Both spellings of `--cache-dir` work. Build ignores `SILEX_CACHE_DIR`. With `--locked`, `--no-cache`, dev code generation or WASM output, the object cache stays off. Statistics go to stderr as `cache: miss`, `cache: hit` or `cache: bypassed`.

Only the Clang step from LLVM IR to a native object can use a hit. Every build runs source admission, type, alias, linearity, space and capability checks, refinement solving and lowering. Release builds generate LLVM IR again. Each build creates the requested archives or links WASM and verifies the resulting objects, archives or WASM before it publishes output. No cache entry supplies a proof.

The SHA-256 key covers the schema, compiler build fingerprint, LLVM IR, ordered arguments, debug mode, resolved Clang executable content and version output. On macOS the compiler resolves the system Clang shim through `xcrun` on every invocation (preserving `DEVELOPER_DIR`/`TOOLCHAINS`). A local tool-hash sidecar record (`<sha256(path)>.sha256`, mode `0600`) maps `(resolved_canonical_path, dev, ino, size, mtime_ns, ctime_ns)` to the executable's `sha256` after opening the binary once and matching `fstat` before and after hashing. Sidecar records are refused for files smaller than 1 MiB (wrapper scripts are always hashed directly) and for files whose `ctime` is less than 2 seconds old. Any malformed, unreadable, or mismatched record forces a rehash. A custom wrapper is the selected executable. The binary digest does not cover tools behind a wrapper or shared libraries such as `libLLVM.so` and `libclang-cpp.so`. If you patch these without changing the executable or its `--version` output, use a new directory or `--no-cache`. The compiler bypasses the object cache if any environment variable starts with `LD_` or `DYLD_`, even if its value is empty.

Use a private directory (0700) separate from the output tree. Unsafe paths disable reuse. The compiler checks owner-only regular files (0600), a manifest of at most 64 KiB and an object of at most 64 MiB. Invalid entries cause a fresh compilation. The compiler replaces the object atomically before it replaces the manifest. SHA-256 detects corruption only. Processes that run as the same OS user are inside the local trust boundary and can replace cached objects, manifests, and tool-hash sidecars. Release, CI, signing, and oracle evidence MUST pass `--no-cache` to every `silexc` build invocation and set `SILEX_CACHE_DIR=""`. The cache has no size limit. Remove the cache directory to clear old entries and stale `.silex-*.tmp` files.

### Flat dependencies, configuration and tests (M69)

The root lists all packages under `vendor/<dep>/`. Each parent lists its direct dependencies with the same paths. Each edge must cover all child grants and stay within the parent grants. The [locked service exception](#locked-service-grants) applies only to explicit root grants. A child shared by two parents must pass both checks. File grants restrict mode and directory scope. Network grants restrict endpoints. Cycles are invalid. The loader pins directories, opens regular files without following links, and uses the same snapshot for the lock digest and compilation.

Manifest arrays may span lines and contain comments. Only the root defines `[config]` and `[policy_aliases]`. For example,

```toml
[config]
label = "worker"
limit = 128
enabled = true

[policy_aliases]
policy_root = "/etc/silex/policy"
listen_addr = "127.0.0.1:8080"

[policy]
capabilities = [
  "Fs[ReadOnly, @policy_root]", # shared with store
  "Net[Listen(@listen_addr)]",
]

[dependencies.store]
path = "vendor/store"
aliases = ["policy_root"]
capabilities = ["Fs[ReadOnly, @policy_root]"]
```

Root source can use `config_str("label")` as an immutable UTF-8 `Slice[u8]`, `config_u64("limit")` as a `u64`, and `config_bool("enabled")` as a `bool`. A missing key or wrong type gives `E0512`. Config values can be present in the binary. Keep secrets out of these tables. Each alias must be forwarded explicitly by every parent. The formatter preserves symbolic arguments. The compiler hashes the sorted, length-prefixed settings for the cache and executable policy.

Tests have no capability grant by default. Use `silexc test --allow-caps=Clock,Rng .` to enable a subset of the manifest grants. The only permitted names are `Clock`, `Rng` and `Thread`. A test may then use `test "time"(let root: RootCap) { let c = cap_clock(root); let _ = clock_utc_secs(c); }`. The checker includes calls through helpers and dependencies. With Sandbox, each child closes inherited descriptors and installs the restricted policy before the test runs.

### Tool contracts

Run `silexc fmt [--check] <path...>` on source files or directories. Check mode reports changes in path order and exits with code 1 for differences. An error returns 2. The formatter retains lexemes and comments, reparses the output, compares the full trees without source spans and checks that a second pass is identical. It validates the input set before replacing files individually. Use owner-controlled directories. The writer rejects symlinks, special files and group- or world-writable parent directories. It assumes processes with the same user credentials are trusted.

Diagnostics, AST dumps, capability manifests and test results use the top-level integer `schema_version` with value `1`. A module manifest requires `module`, `policies` and `exports`. It can also contain `gpu_capabilities`. A package requires `package` and `modules`. Each module entry contains a name and a complete versioned manifest. The reader rejects duplicate or unknown fields, unresolved policies, malformed values, trailing data, more than 64 nested containers and inputs larger than 1 MiB.

Use `silexc --explain E0412` or `silexc --explain=E0412_SPACE_LEAK`. Numeric codes are unique. The four reassigned names are `E0217_TYPE_MISMATCH`, `E0218_ALIAS_CONFLICT`, `E0508_CAP_UNAUTHORIZED` and `E0605_CODEGEN_ERROR`.

## Original design notes

## 1. Naming Candidates

| Name | Extension | Etymology & Positioning | Pros |
|---|---|---|---|
| **Silex** *(Recommended)* | `.sx` | Latin for *flint* (source of *silicon* & sparks). | Evokes bare metal, silicon root-of-trust, and sharp precision; 5 letters, crisp CLI (`silex`), distinct from Rust/Zig/Mojo/Carbon. |
| **Vard** | `.vd` | Old Norse for *warden / guard*. | Strong security & capability-boundary vibe; 4 letters, clean phonetic sound. |
| **Kestrel** | `.ks` | Fast, precise raptor. | Memorable systems name; slightly longer CLI. |
| **Beryl** | `.by` | Hard mineral crystal (emerald family). | Clean, memorable, evokes formal hardness/clarity. |
| **Aegis** | `.ag` | Shield of authority. | Very security-forward, though heavily used across security products. |

*This spec uses **Silex** (`.sx`) as the working codename.*

---

## 2. Why a New Language? (State-of-the-Art Gap Analysis)

Modern systems languages each solve *part* of the problem, but none unify bare-metal control, TEE/GPU memory domains, zero ambient authority, and agent-native ergonomics:

| Dimension | Rust | Zig | Austral | Hylo | Verus | **Silex** |
|---|---|---|---|---|---|---|
| **Memory safety without GC** | Borrow checker (`'a` lifetimes) | Manual (`defer`, safety checks) | Linear types | Mutable Value Semantics (MVS) | Rust + SMT | **MVS + Linear types + Explicit Arenas** |
| **Hidden heap allocations** | Yes (global allocator) | No (explicit `Allocator`) | Manual | Implicit | Same as Rust | **Zero (explicit `cap Alloc` / `Arena`)** |
| **Ambient authority (`Net`/`Fs`)** | Ambient (any crate can open sockets) | Ambient (moving to `Io` param) | **Zero (linear capabilities)** | Ambient | Ambient | **Zero (linear capability tokens + manifest lock)** |
| **TEE / GPU memory spaces** | Flat address space | Flat address space | Flat | Flat | Flat | **Typed spaces (`host`, `gpu`, `dma_shared`, `enclave`)** |
| **Compile-time invariants** | Type-level only | `comptime` asserts | Linear typestate | Value invariants | Full SMT (heavy) | **Decidable SMT refinements + linear typestate** |
| **Agent compile-test loop** | Slow (LLVM + proc-macros) | Fast | Fast | Moderate | Slow | **<200ms Cranelift dev + JSON proof diagnostics** |
| **GPU kernel target** | External FFI (CUDA/CubeCL) | Experimental | No | No | No | **MLIR release backend (x86_64, ARM64, PTX, SPIR-V, WASM)** |

### Core Thesis
In the Agent/LLM era, **90%+ of code is drafted, refactored, and audited by agents**. Rust's two biggest friction points for agents are:
1. **Non-local lifetime inference & proc-macros** (agents burn 4–8 turns fighting lifetime elision and macro-generated errors).
2. **Ambient authority** (an agent-written helper or transitive dependency can silently touch the network, filesystem, clock, or `unsafe` without declaring it in its signature).

Silex removes both while going *closer* to bare metal than Rust.

---

## 3. Core Language Architecture

```mermaid
flowchart LR
    Src[".sx Source (Canonical AST)"] --> Parse["Parser + Typed comptime"]
    Parse --> Type["Linear / MVS / Memory-Space / Capability Checker"]
    Type --> SMT["Decidable Refinement Checker (LIA + BV, <50ms/fn)"]
    Type --> Diag["Structured JSON Proof-Obligation Diagnostics (for Agents)"]
    SMT --> IR["Silex Core IR (SSA + Memory Spaces)"]
    IR --> Dev["Cranelift Backend (<200ms Dev/Test Loop)"]
    IR --> Rel["MLIR Release Backend"]
    Rel --> CPU["LLVM: x86_64 / AArch64 / RISC-V"]
    Rel --> GPU["NVPTX / SPIR-V (GPU Kernels)"]
    Rel --> Edge["WASM / WASI (Sandboxes)"]
```

---

## 4. The Six Language Pillars (Formal Design)

### 4.1 Ownership & Memory Model: MVS + Linear Types + Explicit Arenas
Instead of Rust's lifetime-parameterized references (`&'a mut T`, `Pin<Box<T>>`), Silex adopts **Hylo's Mutable Value Semantics** combined with **Austral's linear types** and **Zig's explicit allocators**:

- **Four parameter passing modes (no lifetime annotations needed):**
  - `let x: T` — immutable, non-escaping scoped borrow (second-class: cannot be stored in structs).
  - `inout x: T` — exclusive, in-place mutable projection (second-class; supports Hylo-style safe subscripts/slices).
  - `sink x: T` — consumes/moves ownership (required for `linear` types).
  - `copy x: T` — explicit trivial copy (only for `Copy` POD types).
- **Linear (`linear struct`) types:** Must be consumed **exactly once** on every control-flow path (including error paths). Cannot be silently dropped, ignored, or duplicated. This enforces **Higher RAII** (e.g., an unconsumed `Nonce` or `Transaction` or `EnclaveSession` is a compile error).
- **Zero implicit heap allocation:** There is no global `malloc`. Any function that allocates must accept `inout a: Arena` or `cap alloc: Alloc`. Arenas can be stack-backed, bump-allocated, or fixed-capacity pools (ideal for KV-cache slabs and zero-OOM enclave request handling).

A call can pass a mutable range directly to an `inout MutSlice[T]` parameter. For example, `fill(inout buf[..])` and `fill(inout buf[lo..hi])` use the same bounds, memory space and loan checks as a named mutable view. The backing storage must allow mutation. The loan ends when the call returns. The compiler treats ranges of the same array as overlapping. Plain scalar range endpoints are read before the call borrows the view. Two distinct arrays can use the same endpoints. Passing an endpoint itself for mutation still conflicts with its use in another argument.

Calls evaluate arguments from left to right. An integer or Boolean local or field passed to a `copy` parameter keeps its value from before the call. Thus `read_tlv(c.end, inout c)` can read the old field value and then change `c`. This rule does not apply to GPU launches, borrowed arguments, aggregate copies or two exclusive accesses.

An `export "C"` function can use `copy` for the same host and enclave scalars that it accepts by `let`. Both modes have the same C signature. A non-scalar `copy` parameter gives `E0601` at this boundary.

### 4.2 Typed Memory Spaces & Non-Leakage (TEE + GPU Native)
Every pointer, slice, and buffer carries a **memory-space qualifier** `@space` checked statically at compile time:

| Space | Physical Meaning | Permitted Flows |
|---|---|---|
| `@host` | Standard host RAM (default) | Readable/writable by CPU; copyable to `@dma_shared` |
| `@enclave` | Confidential VM / GPU CC private memory | **Cannot** flow to `@dma_shared`, `Net`, `Fs`, or `Log` without an explicit `declassify` / `encrypt` capability |
| `@dma_shared` | Unencrypted bounce buffer / host-device ring | Can cross PCIe / NIXL / network boundaries |
| `@gpu(dev)` | Device HBM memory | Only dereferenceable inside `kernel` functions or moved via typed async DMA |

Outside DMA intrinsics, `E0414_DMA_DIRECT_ACCESS` permits only two uses of a local `Slice[u8]@dma_shared` or `MutSlice[u8]@dma_shared` window. Code can read `.len` or pass the local directly to a compatible parameter declared `@dma_shared`. A mutable window can be borrowed as a read-only slice. Generic inference cannot grant this permission. Indexing, slicing, copying, returning and wrapping the window in another value are forbidden.

**Security guarantee:** Passing a decrypted prompt (`Slice[u8]@enclave`) to a logger or HTTP response writer (`Slice[u8]@dma_shared`) is a **compile-time type error**, not a runtime audit finding.

### 4.3 Zero Ambient Authority (Linear Capability Tokens)
Every side effect is a first-class capability token rooted in `fn main(sink root: RootCap)`:

- `cap Net` — [native TCP, UDP and reactor operations](#native-networking-and-reactor).
- `cap Fs` — filesystem access, for example `Fs[ReadOnly, Root("/models")]`. On WASI the launcher enforces directory confinement.
- `cap Clock` — wall-clock and monotonic time (also makes tests 100% deterministic by passing a fake clock!).
- `cap Rng` — CSPRNG / hardware entropy.
- `cap Crypto` — FIPS/hardware crypto primitives (`aws-lc` / BoringCrypto / hardware AES-NI).
- `cap Gpu` — accelerator dispatch & DMA.
- `cap Unsafe` — raw pointer arithmetic, inline asm, C FFI.

**Package-level capability manifest (`silex.toml`):** Every dependency must declare its required capabilities. A JSON parser or receipt verifier with `capabilities = []` is **mathematically incapable** of making network calls, reading files, or executing `unsafe` code.

### 4.4 Decidable Refinement Types & Linear Typestate
Silex includes a **fast, decidable refinement subset** (linear integer arithmetic + bitvectors, capped at a strict per-function solver budget of 50ms so builds never stall):

```silex
type Hex64 = Slice[u8] where self.len == 64 && all_lower_hex(self)
type SafeInt = u64 where self <= 9_007_199_254_740_991
type LowSSig = [u8; 64] where is_canonical_low_s(self)
```

Combined with `linear` typestate:
```silex
linear struct PeerNonce { peer_id: Str, role: PeerRole, bytes: [u8; 32] }
linear struct VerifiedEvidence { peer_id: Str, role: PeerRole, spki: [u8; 91] }

// Consumes `nonce` (single-use guaranteed!) and requires an explicit verifier capability.
fn verify_peer(
    sink nonce: PeerNonce,
    let evidence: Slice[u8],
    let verifier: cap PeerEvidenceVerifier,
) -> Result[VerifiedEvidence, VerifyErr]
```
- **Nonce reuse** is a compile error (`nonce` is linear and consumed on the first call).
- **Skipping verification** to register a peer SPKI is a compile error (`register_peer` only accepts `sink ev: VerifiedEvidence`, which can *only* be constructed by `verify_peer`).
- **Integer truncation & OOB panics** are eliminated by refinement bounds before codegen.

### 4.5 Concrete Preview: Confidential Metering Proof in Silex
Compare how Silex expresses our real `ConfidentialMeteringProof` verification from `receipts.rs`:

```silex
module confidential.metering

import crypto.ecdsa { verify_p256_sha256, Sec1P256PubKey }
import encoding.base64 { decode_strict_64 }

const METERING_DOMAIN: Slice[u8] = b"infrastacks-metering-v1\n"

struct MeteringProof {
    receipt_hash: Hex64,
    request_id_hash: Hex64,
    enclave_binding: Hex64,
    key_epoch: SafeInt,
    input_tokens: SafeInt,
    output_tokens: SafeInt,
    timestamp_ms: SafeInt where self > 0,
    signature_b64: [u8; 88],
}

// Zero ambient authority: NO Net, NO Fs, NO Heap Alloc (uses caller's stack/arena).
pub fn verify_metering_proof(
    let pubkey: Sec1P256PubKey,
    let proof: MeteringProof,
    inout scratch: Arena[512],   // Bounded 512-byte stack arena — statically OOM-free
    let crypto: cap Crypto,
) -> Result[(), VerifyErr] {
    let sig: LowSSig = decode_strict_64(proof.signature_b64)?
        .require_low_s()?;

    let signing_input = build_canonical_input(METERING_DOMAIN, proof, inout scratch)?;
    verify_p256_sha256(pubkey, signing_input, sig, crypto)
}
```
Notice what you get **for free** in 25 lines:
- Statically **OOM-free** (bounded 512-byte stack `Arena[512]`, zero heap allocations).
- Statically **ambient-authority-free** (only `cap Crypto`; cannot touch `Net`, `Fs`, `Clock`, or `Unsafe`).
- Statically **bounds-checked** (`signature_b64` is `[u8; 88]`, `timestamp_ms > 0`, `Hex64` validated at parse boundary).
- **Zero lifetime annotations** (`let` / `inout` only).

### 4.6 Agent-First Compiler & Toolchain Design
1. **No Turing-complete proc-macros:** Replaced with typed, pure `comptime` functions (cannot do I/O, deterministic output).
2. **One canonical grammar:** No formatting debates; low token entropy for LLMs.
3. **Machine-readable proof diagnostics (`--diag=json`):**
   ```json
   {
     "code": "E0412_SPACE_LEAK",
     "span": "src/middleware.sx:142:18",
     "expected_space": "@dma_shared",
     "actual_space": "@enclave",
     "required_capability": "Encrypt[Hpke] | Redact",
     "suggested_fix": "encrypt_response(inout buf, hpke_ctx)"
   }
   ```
4. **Dual backend:**
   - `silex check` / `silex test` → **Cranelift** (written in Rust, memory-safe, `<200ms` incremental compile).
   - `silex build --release` → **MLIR → LLVM / NVPTX / SPIR-V / WASM** with full LTO, SIMD, and C ABI (`extern "C"`).

---

## Implementation and release evidence

See the [benchmark procedures](BENCHMARKS.md), [security architecture](SECURITY_ARCHITECTURE.md), and [changelog](../CHANGELOG.md). Garbage collection, runtime reflection, exception unwinding and a built-in async runtime remain outside the language scope.
