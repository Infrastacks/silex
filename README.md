# Silex (`.sx`)

> Bare-metal, memory-safe, zero-ambient-authority systems programming language for the Agent/LLM era and heterogeneous CPU + GPU + TEE workloads.

**License:** `Apache-2.0 OR MIT` · **Rust MSRV:** `1.96` · **Compiler:** `silexc` (`2.22.0`)

The files in `benchmarks/dynamo-confidential/` use `Apache-2.0`.

See the [Apache License 2.0](LICENSE-APACHE), [MIT License](LICENSE-MIT), [attribution notices](NOTICE) and [dependency licenses](THIRD_PARTY_LICENSES.md).
Read the [contributor guide](CONTRIBUTING.md) before you submit a change. Use the [security policy](SECURITY.md) to report a vulnerability or verify a release.

## Documentation

- [Getting Started](docs/GETTING_STARTED.md) — Building from source, platform support matrix, first native & WASI programs.
- [Language Guide](docs/LANGUAGE_GUIDE.md) — MVS modes, linear types, memory spaces, capabilities, traits & `type Item: Bound;`, refinements, `forall` range contracts, `decreases`, FFI, WASI handles, and known limitations.
- [CLI & Diagnostics](docs/CLI_AND_DIAGNOSTICS.md) — Complete CLI flags, exit codes, stability policy, and all `E01xx`–`E09xx` error codes.
- [Security Architecture](docs/SECURITY_ARCHITECTURE.md) — Threat model, compile-time guarantees vs. runtime trust boundaries, binary verification, cache trust boundary, and `#![forbid(unsafe_code)]` scope.
- [Language Specification](docs/SPEC.md) — Full design specification and implementation parity matrix.
- [Benchmarks](docs/BENCHMARKS.md) — Compile times, object sizes, and workload methodology.
- [Changelog](CHANGELOG.md) — Release history from `v0.1.0` through `v2.22.0` (M1–M163).
- [Flagship Standalone Proof (`examples/silex-shell/`)](examples/silex-shell/README.md) — End-to-end capability-isolated proxy, kernel-confined worker, and pure-Silex RFC 8032 Ed25519 receipt signer.

## Highlights

Silex `v2.22.0` adds TLS 1.3 ALPN, offline DER OCSP checks, server leaf stapling and session resumption with fresh X25519 keys (`psk_dhe_ke`). Early data is disabled. The [language guide](docs/LANGUAGE_GUIDE.md) shows how to check the protocol, verify status and handle a linear ticket.

The release gate checks 66 source mutants and 70 stack boundaries. A caller-owned `TlsWireBuf` now takes 108,808 bytes. See the [stack budgets and image digests](docs/BENCHMARKS.md) before sizing a thread or guest stack. OpenSSL 3.5 supplies test fixtures and local peers only. The tests give no machine-code timing proof or evidence of execution on physical AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware.

### Earlier releases

Silex `v2.21.0` adds enclave HKDF-Expand-Label, authenticated `SXSB` v1 storage, SPIFFE server verification without DNS or IP names, and P-384 signing for TLS 1.3 (M156–M159).

Silex `v2.20.0` completes the `@enclave` cryptography, verifies SEV-SNP reports directly from the host's certificate table, and lets a TLS client check the SPIFFE identity of a server (M152–M155).

- `std.crypto.hash` hashes `@enclave` data with SHA-256, SHA-384 and SHA-512 without any capability. HMAC and HKDF accept `@enclave` messages, and AES-128-GCM can encrypt from and decrypt into `@enclave` memory.
- `verify_sev_snp_report_with_cert_table` and `verify_sev_snp_report_with_vlek_cert_table` take the table from an extended guest request. You must supply the ARK and a current CRL. The entries of the host for these two are never trusted.
- `tls_client_init_pinned_strict` and `tls_client_init_mtls_strict` require an explicit `serverAuth` usage. After the handshake, `tls_server_peer_spiffe_id` returns the SPIFFE ID of the server for the trust domain and the anchors that you allow. The server certificate still needs a matching DNS name or IP address.
- Tests compare the functions with OpenSSL 3, and 78 named mutants must fail specific checks. The SEV-SNP exchange is tested in two parts, not in one guest. No physical SEV-SNP, TDX or GPU hardware was used. See the [security architecture](docs/SECURITY_ARCHITECTURE.md) for the limits of each feature.
- The [release measurements](docs/BENCHMARKS.md) show no change in the pinned boot images, `par_q4_matmul` (70,392 B on macOS Arm64), `TlsWireBuf` (108,416 B) or the GPU verifier stack (57,728 B). All ten compiler crates forbid unsafe Rust. Cargo still locks 44 external packages out of 54 total.

Silex `v2.19.0` lets a confidential guest protect its data at rest with a key that only its own measured image can derive (M148–M151).

- `std.crypto.aead` can encrypt from and decrypt into `@enclave` memory with AES-256-GCM and ChaCha20-Poly1305. The functions release only ciphertext, tags and the result of each check.
- `snp_channel_seal_key_request` and `snp_channel_open_key_response` get a derived key from the AMD secure processor over the encrypted guest channel. The request always binds the guest policy and the launch measurement.
- The attestation verifiers reject reserved report flags, masked or zero chip IDs, and Blackwell certificates with an incomplete `flagsMask` or an unsupported TCB extension.
- Tests run the guest code on a deterministic interpreter and check synthetic messages and evidence that OpenSSL 3 made. 138 named mutants must fail specific checks. No physical SEV-SNP, TDX or GPU hardware was used. See the [security architecture](docs/SECURITY_ARCHITECTURE.md) for the limits of each feature, for example that derived keys have no rollback protection.
- The `v2.19.0` measurements show no change in the pinned boot images, `par_q4_matmul` (70,392 B on macOS Arm64), `TlsWireBuf` (108,416 B) or the GPU verifier stack (57,728 B). All ten compiler crates forbid unsafe Rust. Cargo still locks 44 external packages out of 54 total.

Silex `v2.18.0` completes the attestation path inside a freestanding confidential guest (M144–M147). The guest can take its own SEV-SNP message key, fetch certificates with a report, and request a TDX quote.

- `tee_snp_take_vmpck` moves one VMPCK from the SEV-SNP secrets page into `@enclave` memory and wipes the source. Call it once per key during startup, and pass the key to `snp_channel_init`.
- `tee_snp_extended_guest_request` returns an SEV-SNP report and the host's certificate table. `core.tee::parse_snp_cert_table` checks the table without any capability.
- `std.tee::verify_sev_snp_report_with_vlek_chain` verifies a report that a VLEK signed (Milan and Genoa only). It requires a pinned ARK, a current CRL, and the expected `csp_id`, report data and measurement.
- `tee_tdx_get_quote` submits a TDX `GetQuote` request. `core.tee` encodes and parses its header.
- Tests run the guest code on a deterministic interpreter with hostile host replies, and check synthetic evidence that OpenSSL 3 signed. 125 named mutants must fail specific checks. No physical SEV-SNP, TDX or GPU hardware was used. See the [security architecture](docs/SECURITY_ARCHITECTURE.md) for the limits of each feature.
- The `v2.18.0` measurements show no change in the pinned boot images, `par_q4_matmul` (70,392 B on macOS Arm64), `TlsWireBuf` (108,416 B) or the GPU verifier stack (57,728 B). All ten compiler crates forbid unsafe Rust. Cargo still locks 44 external packages out of 54 total.

Silex `v2.17.0` lets a freestanding confidential guest request its own attestation evidence, and adds an opt-in policy for TDX quotes that need a relaunch (M140–M143).

- `tee_tdx_get_report` requests a local TDX report (`TDREPORT_STRUCT`) for 64 bytes of report data. It clears the output on an error and wipes its private buffers.
- `tee_snp_guest_request` sends one encrypted SEV-SNP guest message. The linear `std.tee::SnpGuestChannel` seals report requests and opens the responses with AES-256-GCM. You must supply a fresh VMPCK, because Silex does not yet read it from the SEV-SNP secrets page.
- `std.tee::verify_tdx_quote_v5_with_pcs_ex` can report Intel's `TD_RELAUNCH_ADVISED` result as a separate identity type. The existing `verify_tdx_quote_v5_with_pcs` still rejects such a quote.
- Tests interpret the emitted guest code with seeded inputs and hostile replies, and 15 named mutants must fail specific checks. CI has no physical SEV-SNP, TDX or GPU hardware. See the [security architecture](docs/SECURITY_ARCHITECTURE.md) for the limits of each feature.
- The `v2.17.0` measurements show no change in the private boot images, `par_q4_matmul` (70,392 B on macOS Arm64), `TlsWireBuf` (108,416 B) or the GPU verifier stack (57,728 B). All ten compiler crates forbid unsafe Rust. Cargo still locks 44 external packages out of 54 total.

Silex `v2.16.0` runs guest code on every vCPU of a confidential VM, gives each SEV-SNP vCPU its own GHCB page, and verifies TDX quotes across a module update (M136–M139).

- `tee_smp_run` runs one worker on all 1 to 64 vCPUs of a freestanding SEV-SNP or TDX guest under `cap Unsafe`. Each vCPU gets a separate part of the output slice, and the call returns after every worker finishes.
- `tee_snp_mmio_{read,write}_{u8,u16,u32,u64}` now also works in those workers. Each vCPU has its own GHCB page between unmapped guard pages.
- `std.tee::verify_tdx_quote_v5_with_pcs` accepts a TD 1.5 quote after an update to a newer TDX module version. Both the launch module and the current module must be `UpToDate`. The call chain uses at most 83,984 B of stack.
- Tests interpret the emitted guest code with seeded vCPU schedules and hostile host replies, and 13 named mutants must fail specific checks. CI has no physical SEV-SNP or TDX hardware. See the [security architecture](docs/SECURITY_ARCHITECTURE.md) for the limits of each feature.
- The `v2.16.0` measurements show no change in the private boot images, `par_q4_matmul` (70,392 B on macOS Arm64), `TlsWireBuf` (108,416 B) or the GPU verifier stack (57,728 B). All ten compiler crates forbid unsafe Rust. Cargo still locks 44 external packages out of 54 total.

Silex `v2.15.0` adds SEV-SNP trapping MMIO, Intel TDX Quote v5 verification and multi-vCPU IGVM images (M132–M135).

- Freestanding x86-64 SEV-SNP guests can use `tee_snp_mmio_{read,write}_{u8,u16,u32,u64}` under `cap Unsafe`. The Silex IGVM linker supplies the GHCB page. In that release only the bootstrap processor could use it.
- `std.tee::verify_tdx_quote_v5_with_pcs` checks TD 1.0 and TD 1.5 quotes against signed Intel collateral that you supply. Set `require_td15` to reject a TD 1.0 quote. The call chain uses at most 84,464 B of stack.
- `--boot-vcpus=<1..64>` adds parked application processors to an IGVM image. In that release they ran no user code.
- Tests interpret the emitted guest code with hostile host replies, and named mutants must fail specific checks. CI has no physical SEV-SNP or TDX hardware. See the [security architecture](docs/SECURITY_ARCHITECTURE.md) for the limits of each feature.
- The `v2.15.0` measurements show no change in the three private boot images, `par_q4_matmul` (70,392 B on macOS Arm64), `TlsWireBuf` (108,416 B) or the GPU verifier stack (57,728 B). All ten compiler crates forbid unsafe Rust. Cargo still locks 44 external packages out of 54 total.

Silex `v2.14.0` adds strict enclave reads and guest operations for confidential VMs (M128–M131).

- Use `fs_read_enclave_strict(inout h, inout dst)` with a read-only handle and an enclave buffer. It reads a complete regular file checked for effective owner, `0600`/`0400` mode, single link, and read-only descriptor, clears the unused tail, and wipes the buffer on error. Authenticate the bytes separately.
- With IGVM `--boot-dma-shared`, the guest requests SEV-SNP PSC or TDX MapGPA before `silex_main`. The host can still change every byte. Shared-window images terminate on `#VC` or `#VE`.
- Freestanding x86-64 TDX guests can use `tee_tdx_mmio_{read,write}_{u8,u16,u32,u64}` under `cap Unsafe` for trapping MMIO. See the [language guide](docs/LANGUAGE_GUIDE.md) for checked examples.
- Tests interpret the emitted guest code with hostile VMM replies. CI has no physical SEV-SNP or TDX hardware. See the [security architecture](docs/SECURITY_ARCHITECTURE.md) for the limits of each feature.
- The `v2.14.0` measurements are 70,392 B for `par_q4_matmul` on macOS Arm64, 108,416 B for `TlsWireBuf` and 57,728 B of verifier stack. The three private boot images are byte-identical to v2.13.0. All ten compiler crates forbid unsafe Rust. Cargo still locks 44 external packages out of 54 total.

Silex `v2.13.0` adds confidential CUDA activation, IGVM shared-memory windows and an AVX-512 VNNI profile (`M124–M127`). The compiler crates still forbid unsafe Rust, and the lockfile still has 44 external packages.

- `silex_gpu_session_activate_confidential` creates a confidential CUDA context only after the pure-Silex verifier in [`runtime/silex_gpu_cc_verifier.sx`](runtime/silex_gpu_cc_verifier.sx) accepts fresh Hopper or Blackwell evidence (`57,728 B` max stack). It is an opt-in build of [`runtime/silex_gpu_rt_cuda.c`](runtime/silex_gpu_rt_cuda.c).
- `--boot-mmio` and `--boot-dma-shared` work with `--boot-format=igvm` for SEV-SNP and TDX. In that release the host had to convert DMA memory before guest entry.
- `--cpu-profile=x86-64-avx512-vnni` lowers signed 8-bit and Q4 dot products to `vpdpbusd` behind a startup guard that checks CPUID and XCR0 mask `0xE6`.

These features are tested with mock drivers, image parsers, disassembly and simulated CPUID values. This project has not run them on a physical GPU, a SEV-SNP or TDX host, or an AVX-512 VNNI CPU. See the [changelog](CHANGELOG.md) for details.

Silex `v2.12.0` adds strict read-only snapshots, full-edge GPU revocation, a Vulkan 1.2 host runtime and an AVX-VNNI-INT8 profile (`M120–M123`). The compiler crates still forbid unsafe Rust, and the lockfile still has 44 external packages.

- `fs_mmap_ro_strict` compares two POSIX `fstat` observations of the open descriptor, before and after the copy. It rejects unsafe ownership, links or mode bits, and any change in those fields, the size or the timestamps. It does not inspect non-POSIX ACLs or prevent writes through a writable descriptor or mapping that existed before the call. To authenticate the content, verify a cryptographic digest or signature over the sealed snapshot bytes.
- `std.tee::verify_gpu_evidence_v2` requires a current CRL for every issuer edge that the caller selects (`56,592 B` max stack).
- [`runtime/silex_gpu_rt_vk.c`](runtime/silex_gpu_rt_vk.c) loads `--emit=spv-bin` modules with embedded ABI records. The host must authenticate each module first.
- `--cpu-profile=x86-64-vnni-int8` lowers signed 8-bit and Q4 dot products to `vpdpbssd` behind a startup CPU guard.

The Vulkan runtime is tested with a mock driver, and `vpdpbssd` is checked by disassembly. Neither has run on physical GPU or AVX-VNNI-INT8 hardware in this project. See the [changelog](CHANGELOG.md) for details.

Silex `v2.11.0` adds pure-Silex NVIDIA Blackwell 5-cert `DiceTcbInfo` (`2.23.133.5.4.1.1`) GPU attestation verification, `F-028` delegated `RootCap` `inout` diagnostics, a pure-Rust IGVM v1 Intel TDX private-RAM guest boot emitter (`--boot-tee=tdx`), AMD SEV-SNP Report v5 (ABI v1.58) & pure-Silex offline signed Intel PCS collateral (`TcbInfo` v3 + `QEIdentity` v2) verification, validated binary SPIR-V emission (`--emit=spv-bin`), ABI v2 CUDA quarantine/attestation regression hardening, and a 3-lane `SILEX_SIM_SEED` dual-backend fuzz gate (`M115–M119`) with zero new external dependencies (`44` external crates) and `#![forbid(unsafe_code)]` across all 10 compiler crates: adds sealed `std.tee::VerifiedBlackwellGpuIdentity` + `verify_blackwell_gpu_evidence_v1` (`55,520 B` max stack, exact 5-cert P-384 `Leaf <- BROM <- Device Identity CA <- Intermediate CA <- Root CA` chain, full time/path validation including pinned Root CA, mandatory complete direct Root + Intermediate CRLs covering `chain[3]` and `chain[2]`, strict `DiceTcbInfo` `[6]` 1–2 SHA-384 FWIDs with all-zero `fwids[1]` and `[7]` DICE operational flags rejecting `notSecure`/`recovery`/`debug`, rejecting `.5.4.1`/`.5.4.5`/SPDM 1.2/`NVDAOD`, leaving Hopper `verify_gpu_evidence_v1` unchanged) and refines `E0503_MANIFEST_CAP_DENIED` to name offending `inout` parameter(s) on delegated `RootCap` services with local-buffer + minimal-return guidance (`F-028`); adds pure-Rust `--boot-format=igvm --boot-tee=tdx` (single-vCPU pinned IGVM v1 `platform_type = 3`, `shared_gpa_boundary = 1 << 47`, `TdxPolicy = 0x2` `sept_ve_disable`, zero `VP_CONTEXT`/`TD_HOB`/`MEMORY_MAP`, measured BFV reset page `0xFFFF_F000` with `0xFFFF_FFF0` `jmp rel32` into low-RAM 32→64 startup verifying `TDG.VP.INFO` `VCPU_INDEX == 0` / `GPAW == 48` / `DEBUG == 0` / `SEPT_VE_DISABLE == 1` BEFORE touching `RSP`, stack-free AP park + `ReportFatalError` `RCX = 0x1C00` / `R11 = 0x10003` + `cli; jmp $` with zero `hlt`, final-op `pio_*` rejection across imported helpers, and unified overflow-checked half-open physical intervals while preserving byte-identical `12,288 B` PVH and `65,536 B` private SEV-SNP IGVM baselines and keeping IGVM MMIO/DMA rejected with `E0604`); extends `core.tee::parse_sev_snp_report` & `std.tee::VerifiedSevSnpIdentity` for AMD SEV-SNP Report v5 (`0x1F8` `LAUNCH_MIT_VECTOR`, `0x200` `CURRENT_MIT_VECTOR`, v5-only `0x208..0x2A0` zero check, leaving `REPORT_ID_MA` `0x160..0x180` untouched, `43,648 B` max stack), adds single-pass `std.json::json_object_get_range`, and ships sealed `std.tee::VerifiedTdxPcsIdentity` + `verify_tdx_quote_v4_with_pcs` (`81,472 B` max stack, single Root CRL covering both PCK Intermediate CA and `Intel SGX TCB Signing` leaf CN, PCK `1.2.840.113741.1.13.1` SGX TCB/PCESVN/PCEID/FMSPC extraction, ordered first-match `tcbLevels` across QE/platform/module identities for both `svn[1] == 0` and `svn[1] > 0`, raw `REPORTBODY` `MISCSELECT`/`ATTRIBUTES`/`SEAM` masking, and `tcbEvaluationDataNumber` anti-rollback); adds `--emit=spv-bin` requiring `mlir-translate --serialize-spirv` + `spirv-val --target-env vulkan1.2` + Rust SPIR-V 1.5 header checks (`0x07230203`/`0x00010500`, `E0605_CODEGEN_ERROR` and zero published files on failure, deterministic `<stem>.spv.bin.gpu.json`, mandatory in Linux CI & release workflows) while preserving `SILEX_GPU_RT_ABI_VERSION 2u` and `REAL + CONFIDENTIAL` `ATTESTATION_REQUIRED` compute blocks; and ships `m119_v211_fuzz_gate` (3 lanes across Cranelift & LLVM; physical GPU/TEE silicon execution remains deferred).

Silex `v2.10.0` adds pure-Silex NVIDIA Hopper SPDM 1.1 GPU attestation verification, a pure-Rust IGVM v1 SEV-SNP guest boot emitter, generation-tagged AMD Turin & mandatory dual-CRL Intel TDX verification, freestanding `tee_tdcall_rtmr_extend`, and a 3-lane `SILEX_SIM_SEED` dual-backend fuzz & signed-policy gate (`M110–M114`) with zero new external dependencies (`44` external crates) and `#![forbid(unsafe_code)]` across all 10 compiler crates: adds `core.tee::parse_spdm_measurement_report_v1` (`UnverifiedSpdmMeasurementReport`, strict DMTF DSP0274 + NVIDIA Opaque Data v1 FWID type `20` grammar, `234..=8192 B`) and sealed `std.tee::VerifiedGpuIdentity` + `verify_gpu_evidence_v1` (rolling 2×4 KiB GPU-only PEM decoder for 1–5 cert Hopper chains, `ecdsa_p384_sha256_verify_der` GPU CRL helper, exact leaf `2.23.133.5.4.1` FWID + `chain[1]` SPKI binding, role-bound optional Root & Identity-CA complete direct CRLs, `55,168 B` max stack — NVIDIA Blackwell `TcbInfo` multi-FWID deferred to `v2.11.0+`); adds pure-Rust `--boot-format=igvm --boot-tee=sev-snp` (IGVM v1 `format_version = 1`, 24 B fixed header + IEEE CRC-32, `SUPPORTED_PLATFORM` SEV-SNP, `GUEST_POLICY = 0x30000`, dedicated 64-bit stub with GHCB MSR termination and zero `hlt`, 32-gate IDT + accessed-bit GDT, C-bit 51 W^X page tables, `SECRETS`/`CPUID` GPAs in `[0x100000, 0x1000000)`, unmapped guard page, and exact 4 KiB SEV-SNP VMSA at `0xFFFFFFFFF000`, while preserving the exact `12,288 B` default PVH image and rejecting `--boot-tee=tdx` or boot MMIO/DMA windows with `E0604`); adds `std.tee::verify_sev_snp_report_with_chain_ex` (`SEV_SNP_GEN_MILAN_GENOA = 0`, `SEV_SNP_GEN_TURIN = 1` with `structVersion = 1`, raw 8-byte `hwID`, `fmcSPL` `.1.3.9`, `chip_id[8..64] == 0`, 5-component rollback enforcement, `43,296 B` max stack) and `std.tee::verify_tdx_quote_v4_with_crls` (mandatory complete direct PCK + Intermediate CA CRLs plus full QE MRSIGNER/SVN & `TEE_TCB_SVN` policy, `70,928 B` max stack); adds freestanding `x86_64-unknown-none-elf --release` `cap Unsafe` `tee_tdcall_rtmr_extend` (`TDG.MR.RTMR.EXTEND` leaf `2`, pre-call `rtmr_idx > 3 || digest.len != 48 -> u64::MAX`, entry-block 112 B aligned local tracked in `.stack_sizes`, zeroed `R8..R11`, unconditional 64 B volatile wipe, requiring a private identity-mapped stack VA == GPA); and ships `m113_v210_fuzz_gate` (500 Lane 1 mutations + 154 Lane 2 signed policy-violation cases across Cranelift & LLVM + 8 Lane 3 seeded IGVM structural images; physical GPU/TEE silicon execution remains deferred).

Silex `v2.9.0` completes offline pure-Silex TEE certificate-chain verification, `dma_*_pod` privacy hardening, SPIR-V-MLIR ABI v2 metadata parity, an opt-in mock-verified attest-only NVML Confidential Computing bridge, freestanding `x86_64` TEE intrinsics, and labeled `SILEX_SIM_SEED` TEE fuzzing (`M105–M109`) with zero new external dependencies (`44` external crates) and `#![forbid(unsafe_code)]` across all 10 compiler crates: adds `std.tee::verify_sev_snp_report_with_chain` (AMD Milan/Genoa ARK→ASK→VCEK RSA-4096-PSS-SHA384 chain, optional ARK-issued ASK CRL, exact `.1.1`/`.3.1`/`.3.2`/`.3.3`/`.3.8`/`.4` VCEK extensions, `SIGNING_KEY == VCEK`, `40,064 B` max stack) and sealed `std.tee::VerifiedTdxIdentity` + `verify_tdx_quote_v4` (strict LF/64-char PEM PCK chain against caller-pinned Intel Root CA, optional 21-octet-serial PCK leaf CRL, QE `ISVPRODID == 2`/`DEBUG == 0`/`expected_qe_mrsigner`/`min_qe_svn`, exact `TEE_TCB_SVN[1]` module-version equality, P-256 quote + QE signature verification, `65,680 B` max stack) using a private attestation X.509/CRL profile (`x509_attest_*`, leaving live TLS `std.crypto.x509` strict) while tightening `dma_read_pod`/`dma_write_pod` to reject foreign private struct names, fields, and phantom type arguments with `E0308_PRIVATE_FIELD`; emits deterministic `<stem>.spv.gpu.json` (`schema_version: 2`, `format: "spirv-mlir"`, `mlir_sha256`, `local_size_x`, `storage_stride_bytes: 8`, rejecting constant `block_x > 1024`) alongside `--emit=spv` and adds an opt-in (`-DSILEX_NVML_PATH`) attest-only NVML CC evidence bridge in [runtime/silex_gpu_rt_cuda.c](runtime/silex_gpu_rt_cuda.c) (exact upstream `nvml.h` `_Static_assert` layouts, PCI Bus ID binding, strict MIG rejection, PROD-only CC checks, `ctx == NULL` dispatch gate blocking all 11 non-attest ops with zero CUDA calls, `SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES = 13364u`, mock-verified on macOS/Linux — not physical-GPU hardware-tested); adds freestanding `x86_64-unknown-none-elf` `cap Unsafe` TEE intrinsics (`tee_vmgexit`, `tee_pvalidate`, leaf-allowlisted `tee_tdcall` `{1, 3, 4, 6}` with zero-init `R10`/`R11` and error zeroing, `E0604` outside `x86_64-unknown-none-elf` to protect against red-zone hazards, verified via `llvm-objdump` opcodes — not physical TEE hardware-tested); and adds freestanding-safe `core.tee::parse_gpu_evidence_v1 -> Option[UnverifiedGpuEvidence]` plus a 350-case/seed labeled `SILEX_SIM_SEED` dual-backend TEE differential fuzz gate (`m108_tee_evidence_fuzz`) with 100% bit-exact field-digest parity between Cranelift and LLVM.

Silex `v2.8.0` delivers the synchronous PTX-only GPU runtime ABI v2, an opt-in mock-verified host-C CUDA Driver API backend, PVH uncached MMIO windows + VirtIO split virtqueues, and pure-Silex TEE attestation (`M100–M104`) with zero new external dependencies (`44` external crates) and `#![forbid(unsafe_code)]` across all 10 compiler crates: bumps [include/silex_gpu_rt.h](include/silex_gpu_rt.h) to `SILEX_GPU_RT_ABI_VERSION 2u` with line-anchored `// silex.abi.v2` PTX signatures and deterministic `<name>.gpu.json` (`ptx_sha256`, exact slice kind/width and block constraints, no `protection` field), unified generational handles, and full validation parity in `sim.c` (valid `SIM` launch returns `SILEX_GPU_ERR_UNSUPPORTED` without mutating buffers); adds opt-in standalone [runtime/silex_gpu_rt_cuda.c](runtime/silex_gpu_rt_cuda.c) (zero CUDA SDK headers, compile-time `#error` + runtime absolute-path pinning before `dlopen(..., RTLD_NOW|RTLD_LOCAL)`, strict per-thread context stack push/pop-before-destroy discipline, zero-init allocations, mandatory synchronous wipe before `cuMemFree_v2`, uniform poison-and-quarantine on any drain/sync/wipe/context-fatal error, `REAL+CONFIDENTIAL` fail-closed `ATTESTATION_REQUIRED` in `v2.8.0`, verified on macOS/Linux via a real-context-stack mock-`libcuda` CI harness — not physical-GPU hardware-tested); extends `--freestanding --boot-format=pvh|multiboot2` with repeatable `--boot-mmio <base>:<size>` multi-level PDPT/PD/PT `PCD|PWT|NX` uncached mappings (preserving the exact `12,288 B` default PVH image and `EFER.NXE`) and guard-paged `--boot-dma-shared=<size>` with exact `native::admit` signature and non-refinement enforcement, exhaustive `mmio_{read,write}_{u8,u16,u32,u64}` + freestanding `x86_64` `pio_{in,out}_{u8,u16,u32}` intrinsics, and linear const-generic `core.virtq` (`Virtq[const Q]`, private RAM bookkeeping, payload confinement, strict release/acquire `dma_fence()` ordering, verified via [examples/freestanding_virtio/main.sx](examples/freestanding_virtio/main.sx) and QEMU boot); and ships freestanding-safe `core.tee` (`UnverifiedSevSnpReport` v2/v3, `UnverifiedTdxTdReport` with 17 zero-checked reserved bytes, and parse-only `UnverifiedTdxQuote` v4) plus sealed `std.tee` (`VerifiedSevSnpIdentity` with private fields + `Seal` enum + compiler-level `arena_alloc_slice` foreign-private-field/type-name rejection in `E0225`, verified via real P-384 `ecdsa_p384_verify_der` over `raw[0..672]` with canonical minimal DER encoding).

Silex `v2.7.0` delivers the multi-core confidential inference substrate and frontier agent-harness verification (`M95–M99`) with zero new external dependencies (`44` external crates) and `#![forbid(unsafe_code)]` across all 10 compiler crates: adds capability-gated immutable snapshot mapping (`MmapRo[Root(p)]`, `fs_mmap_ro`, `mmap_as_slice`, `mmap_close`) loading up to 4 GiB into sealed read-only anonymous pages (`mprotect(PROT_READ)`, `0x7ffff000`-capped chunked `pread` for `>= 2 GiB` Darwin support, zero `SIGBUS`, ancestor-preserving MVS loan rules `E0204`/`E0203`/`E0207`, and Linux seccomp-bpf `PROT_EXEC` denial); adds zero-copy scoped multi-core parallelism (`par_for_chunks` under `cap Thread`) sharing immutable `let Slice[T]@host` (including `MmapRo` views) across disjoint `inout MutSlice[U]@host` chunks with a dedicated 64-worker pool, unified bounded-CAS claim loop, caller/worker `PTHREAD_CANCEL_DISABLE`, `_exit(126)` join-failure termination, DMA taint propagation through `chunk_len`, and hard `E0606` stack budgets — powering [benchmarks/par_q4_matmul/par_q4_matmul.sx](benchmarks/par_q4_matmul/par_q4_matmul.sx) (`70,168 B` kernel-sandboxed binary) to **`709.93 GOPS`** on 8 threads (**6.41×** scaling, **3.38×** faster than Clang `-O3 -pthread` at `209.98 GOPS`, **3.80×** faster than Rust `-O3` at `186.72 GOPS`, bit-exact parity across both backends); adds `x86_64` SSE2 `pmaddwd` baseline lowering (PVH-safe) plus `--cpu-profile=x86-64-v3` (AVX2 `vpmaddwd`) and `--cpu-profile=armv8-dotprod` (Linux `sdot.4s`) with baseline CPUID+`XGETBV(0)` / `HWCAP_ASIMDDP` startup guards before `__silex_sandbox_init`, undefined `llvm.*` symbol rejection, and per-profile `__silex_ct_*` branch-freedom checks; and ships post-parser 128-depth hardening on 32 MiB scoped threads, child-process-isolated compiler fuzzing (`SILEX_FUZZ_SEED`, 400 crash cases + 25 dual-backend differential oracle programs), proved-contradiction `W0701_VACUOUS_REQUIRES` detection + benchmark mutation-to-fail oracles, and 32-seed `SILEX_SIM_SEED` deterministic chaos simulation across `std.tls` (including mTLS clock pinning), `std.http`, and `std.crypto.x509`.

Silex `v2.6.0` adds portable `uint16_t*` storage C-ABI support for `Slice[bf16]`, `MutSlice[bf16]`, `inout bf16`, and `#[repr(C)]` `bf16`/`[bf16; N]` fields (strictly rejecting by-value `let`/`copy`/`-> bf16` and `@enclave` `bf16` C boundaries with `E0601`), register-only `IrInst::SIMD_BF16X8_TO_F32X8` (`align 2`, memory-space verification, typed 17-ID scalarization), and 4-column register-blocked [benchmarks/systems/bf16_matmul.sx](benchmarks/systems/bf16_matmul.sx) jumping **`9.96×`** over `v2.5.0` to **`41.15 GFLOPS`** (`128×128×512`, `2,040 B` stripped `.o` — **4.81×** Clang `-O3` and **7.82×** Rust `-O3`, bit-exact RNE parity) alongside **`216.48 GOPS`** `q8_matmul.sx` and **`105.57 GOPS`** `q4_matmul.sx`, plus structured `try_emit_mlir_with_mode` CLI error propagation (`E0604`/`E0603`); closes `F-026` so `silexc fmt` resolves explicit nested virtual workspace manifests (`<nested>/silex.toml`) strictly outside `vendor/`, packages, and all outer members via two-way canonical confinement while unifying root-owned macOS `/tmp`/`/var`/`/etc` alias checks; adds authenticated `std.crypto.x509` CRL metadata (`X509CrlMetadata`, `x509_verify_crl_issuer`, `x509_verify_crl_with_meta`, `x509_crl_number_cmp`) with RFC 5280 §5.2.3 20-byte unsigned `cRLNumber` canonicalization (`0 B` `TlsWireBuf` growth at `108,416 B`); and adds sandboxed-program startup anti-dump (`RLIMIT_CORE=0` on Linux/macOS + `PR_SET_DUMPABLE=0` on Linux before confinement), a machine-code `__silex_ct_*` branch-freedom CI gate, and a `silex-refine` bounds-elision differential equivalence harness.

Silex `v2.5.0` adds vectorized native Q4 nibble unpacking (`IrType::V8I8` align-1 loads + `IrInst::SIMD_UNPACK_Q4X16` register-only unpack with checked scalarization and zero unpack stack slots) and a 4-column register-blocked [benchmarks/systems/q4_matmul.sx](benchmarks/systems/q4_matmul.sx) jumping **`6.67×`** over `v2.4.0` to **`104.91 GOPS`** (`64×64×1024`, `1,968 B` stripped `.o` — **14.04×** Clang `-O3` and **3.78×** Rust `-O3`, bit-exact parity) alongside a new bit-exact `v8bf16` matmul benchmark ([benchmarks/systems/bf16_matmul.sx](benchmarks/systems/bf16_matmul.sx)) while sustaining **`216.48 GOPS`** on `q8_matmul.sx` (`128×128×1024`); closes `F-025` so `silexc fmt` formats explicit `.sx` files (single or mixed batches) and strictly non-member directories inside virtual workspaces while hardening trailing-slash symlink confinement (`admission::confined`), `vendor/` refusal, mixed-batch diagnostics, and bounded traversal caps; and adds immediate fail-closed `std.tls` `tls_close()` (non-destructive queued-TX drain + `clear_handshake` reset), `tls_peer_anchor_index`, and pure-Silex bounded offline RFC 5280 DER CRL verification (`x509_verify_crl`, `X509RevocationStatus`, `X509_MAX_CRL_BYTES = 65536`, `X509_MAX_CRL_ENTRIES = 1024`, `X509_MAX_CRL_EXTENSIONS = 16`) with zero `TlsWireBuf` size growth (`108,416 B`).

Silex `v2.4.0` adds named sibling workspace-member dependencies (`workspace = true` in flat closures with per-edge diamond capability checks, single-read `O_NOFOLLOW` capture, `-p`/`--package` on `silexc inspect` & `verify`, and `silexc --version --no-cache` closing `F-023` & `F-024`), register-blocked quantized SIMD & `v8bf16`/`v4i32` inference primitives with strictly non-wrapping `base + k * c + d` bounds/overflow elision (reaching **`213.72 GOPS`** on `128×128×1024` and **`226.72 GOPS`** on `64×64×1024` in [benchmarks/systems/q8_matmul.sx](benchmarks/systems/q8_matmul.sx) — **1.91× faster** than Clang `-O3` and **3.20× faster** than `rustc -C opt-level=3`, with zero inner-loop traps — plus [benchmarks/systems/q4_matmul.sx](benchmarks/systems/q4_matmul.sx)), and standards-compliant SPIFFE X.509-SVID URI SANs (`0x86`), strict EKU mTLS (`tls_server_init_mtls_strict`, `X509EkuPolicy::RequireExplicit`), and multi-CA-safe peer identity getters (`tls_peer_leaf_sha256`, `tls_peer_spiffe_id` with zero `TlsWireBuf` size growth).

Silex `v2.3.0` delivered vector-accumulating quantized SIMD (`simd_dot_acc_i8x16`, `simd_dot_acc_q4x16`, `simd_hadd_i32x4`) with sound non-wrapping scaled-loop bounds-check elision (emitting a 5-instruction Apple Silicon `sdot.4s` inner loop with zero bounds traps in [benchmarks/systems/q8_matmul.sx](benchmarks/systems/q8_matmul.sx)), constant-time RFC 6979 ECDSA P-256 signing (`std.crypto.ecdsa`) and TLS 1.3 P-256 + mutual TLS (`std.tls`, verified against live OpenSSL 3.5), X.509 validity timestamps (`F-021`), unified 128-SAN cap (`F-022`), `sha384_wipe`/`tls_wire_wipe`, virtual multi-package `[workspace]` manifests (`E0513_INVALID_WORKSPACE`, `-p`/`--package`), and bounded hosted `cap Args` with tightened `native_verify` symbol checks.

Silex `v2.2.0` added inference-class systems primitives across both backends: deterministic floating-point & portable SIMD/quantized math (`f32`/`f64`, storage-only `f16`/`bf16`, `v4f32`/`v8f32`/`v8f16`/`v16i8`/`v4i32`, zero-`libm` activations, `simd_dot_i8x16`/`simd_dot_q4x16`, and [benchmarks/systems/q8_matmul.sx](benchmarks/systems/q8_matmul.sx)), GPU workgroup `@gpu_shared` SRAM tiling with uniform `gpu_barrier()`, warp shuffles, MMA, static/simulator data-race checking (`E0219`, `E0237`, `E0238`), a pure-Rust `--freestanding --boot-format=pvh|multiboot2` x86-64 micro-VM image builder ([examples/freestanding_vm/main.sx](examples/freestanding_vm/main.sx), 12 KiB PVH image with 4 KiB hardware `W^X` paging and stack guard page), and `std.crypto`/`std.tls`/`cap Net` hardening (`sha256_wipe`/`sha512_wipe`, `x509_parse_cert`, `tls_client_init_pinned`, `net_tcp_shutdown_write`).

Silex `v2.1.0` introduced pure-Silex `std.crypto.*` (`hash`, `hkdf`, `aead`, `x25519`, `ed25519`, `ecdsa`, `rsa`, `x509` with constant-time secret-key/tag operations and strict DER/X.509v3 verification), sans-I/O RFC 8446 TLS 1.3 client and Ed25519 server (`std.tls`) with `linear struct TlsSecrets@enclave`, streaming `std.http` (`ChunkDecoder`, `SseParser`), bounded `std.json` (`max_members <= 256`, `JSON_MAX_DUP_SCAN_BYTES`, `JsonCursor`, `JsonWriter`), native `cap Clock`/`cap Rng`, and non-elidable `secure_zero`.

Use `T: Trait[Item = U]` to require a specific associated type and `type Item: Bound;` on trait declarations to require user-declared trait bounds on implementations. The [parser benchmark](benchmarks/systems/verified_slice_parser.sx) checks an ASCII prefix with `(forall i in 0..k: buf[i] <= 127)`. The range excludes `k` and uses one `@host` view.

The [WASI relay](benchmarks/wasi_fs_relay/) reads from `/in` and writes to `/out`. A linear `WasiFd[Root("/in")]` requires the matching root on every operation. Close each handle once. The launcher must isolate the two directories.

The [frame relay](benchmarks/systems/verified_ring_codec.sx) proves loop descent with `decreases` and calls a const-generic trait method. Traits support associated types and generic default methods. Direct recursive calls can prove descent with `decreases`. The [64-byte SPSC ring](benchmarks/systems/dma_ring64.sx) uses coherent CPU fetch-add and compare-and-swap. Keep device writers away from the atomic words.

Use [the MPSC ring](benchmarks/systems/dma_mpsc64.sx) for multiple CPU producers and one consumer. For WASI files, match the exact guest directory name in the grant and launcher preopen.

Run `silexc build app.sx --release --out out --cache-dir cache --stats` twice to reuse the Clang object. Build always verifies the program and output. It ignores `SILEX_CACHE_DIR`. Dev, WASM, `--locked` and `--no-cache` builds bypass this cache. SHA-256 detects corruption only. Processes on the same account can change cache objects and tool hash records. For release, CI, signing and oracle evidence, pass `--no-cache` to every build. For builds through `build.rs`, set `SILEX_CACHE_DIR=""` and verify that no command passes `--cache-dir`. Stop if cache reads are enabled. Run warm-cache measurements in a separate step.

Use `silexc build app.sx -g --emit=obj,lib` for DWARF 4 line tables, variables and types under `/silex`. Use `--release -g --emit=obj,llvm-ir` to inspect the LLVM metadata. Bare-metal x86-64 and AArch64 accept `x86_64-unknown-none-elf` and `aarch64-unknown-none-elf` with `--freestanding`.

Run `silexc check app.sx --cache-dir "$HOME/.cache/silex" --stats` twice. A clean first run reports `cache: miss`. An unchanged second run reports `cache: hit`. An unavailable cache reports `cache: disabled`. Status goes to stderr. Use `--no-cache` for a cold check. The compiler ignores `SILEX_CACHE_DIR` under `--locked`. An explicit directory still works.

Keep the cache outside the Git checkout. Use mode `0700` for the directory and `0600` for entries. Anyone with your account can forge a pass. Always use cold checks for CI, releases and audits. Build, test and inspect always verify from source.

Check the initial state for `E0705` and each loop update for `E0706`. Reduce generic specializations for `E0805`. The [DMA loopback](benchmarks/systems/dma_descriptor_ring.sx) sends a descriptor through a single-producer, single-consumer ring.

## Targets and GPU tests

Use `silexc build --target=<triple>` with `aarch64-apple-darwin`,
`x86_64-unknown-linux-gnu`, or `aarch64-unknown-linux-gnu`. The default is
the compiler host. Both backends support these hosted targets.

The 32-bit bare-metal targets `thumbv7em-none-eabihf` and `riscv32imac-unknown-none-elf`
have **compile-and-layout-verified** support. Use `--release --freestanding`
for builds. Object and archive output require a Clang backend for the target.
Use `--emit=llvm-ir,mlir` to generate text without Clang.

For WebAssembly, use `wasm32-unknown-unknown` or `wasm32-wasip1` with
`--release --emit=wasm --require-wasm-tools`. Install Clang and `wasm-ld`.
The unknown target requires zero imports. On `wasm32-wasip1`, the package
policy and explicit `cap Clock` and `cap Rng` tokens can authorize
`clock_time_get` and `random_get`. The compiler checks the linked imports.
See the [WASI entropy example](benchmarks/wasi/wasi_entropy.sx).

Use a linear `WasiFd` for [file I/O](benchmarks/wasi_fs/wasi_file_io.sx). Raw reads and writes accept only stdio 0 through 2. The [stream hash](benchmarks/wasi_fs/wasi_stream_hash.sx) uses a separate Fs-only policy. It reads descriptor 0 and writes a 32-byte SHA-256 digest to descriptor 1. The host controls descriptors and guest memory.

The [frame cursor](benchmarks/systems/verified_frame_cursor.sx) uses inherent methods and proves `old(self.off)` contracts on normal and early exits. Write `(inout c).advance(buf)` for a mutation and `(sink c).finish()` for a transfer. The [host pipeline](benchmarks/systems/spsc_host_pipeline.sx) keeps its split channel in host memory and uses volatile DMA atomics for status.

Both native backends verify every object and archive before publication.
The [TLV parser](benchmarks/systems/verified_slice_parser.sx) checks the
header range at the C boundary. Its internal helper uses `requires` and
`ensures`. The compiler proves all three header reads are in bounds.
See the [measurements](docs/BENCHMARKS.md) and [v2.6 specification](docs/SPEC.md).

```sh
silexc check app.sx --target thumbv7em-none-eabihf
silexc build app.sx --target thumbv7em-none-eabihf --release --freestanding --emit=obj,lib
```

Both commands accept `--max-stack-bytes N`. The default is 4096 bytes on
32-bit targets. Hosted targets have no default limit. With a limit, the
compiler checks every function and rejects recursion and calls to external
functions with unknown stack use. It adds local storage, padding, and a
register and argument allowance along each call path. Verify the final
machine stack size separately, including runtime helpers and interrupts.

Use `silexc test --gpu=sim` to run kernels in barrier-lockstep simulation on the CPU.
The simulator checks functional results, buffer bounds, confidentiality, and inter-thread write-write / read-write races within executed paths and launch sizes (supplementing the compile-time `E0219` / `E0237` / `E0238` static checks). Production builds reject this flag.

In simulation mode, the runner also calls internal functions with the
`sim_test_` prefix that return unit. It supplies each slice with eight
zeroed scalar elements. Name each GPU slice `public_...` or `secret_...`.
The prefix sets the allocation policy once. A launch must match the policy of
every GPU slice. List each required GPU capability in `silex.toml`.
Use an enclave slice for confidential readback. The runner rejects zero
dimensions, blocks larger than 1024 threads, and launches that exceed
16,777,216 work-items.

```sx,ignore
module example
kernel fn increment(inout data:MutSlice[u8]@gpu) {
    let i = gpu_block_id_x() * gpu_block_dim_x() + gpu_thread_id_x();
    data[i] = data[i] + 1u8;
}
fn sim_test_increment(inout src:MutSlice[u8], inout dst:MutSlice[u8],
                      inout public_data:MutSlice[u8]@gpu, let g:cap Gpu) {
    src[7] = 41u8;
    copy_to_gpu(src, inout public_data, g);
    gpu_launch(increment, 2usize, 4usize, g, inout public_data);
    copy_from_gpu(public_data, inout dst, g);
    if dst[7] != 42u8 { let failed = dst[9]; }
}
```

For `build` and `test`, select GPU formats with `--emit=mlir,ptx,spv`.
The test command validates these formats without saving them. The build
command writes the selected files. MLIR uses `mlir-opt`. PTX uses `ptxas`.
SPIR-V uses `mlir-translate` to serialize the MLIR before `spirv-val` runs.
Missing tools cause an explicit skip. A validator failure stops the command.
Use `--require-gpu-tools` to fail on missing tools too. With this flag,
omitting `--emit` selects all three GPU formats.
