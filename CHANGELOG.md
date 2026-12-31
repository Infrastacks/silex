# Changelog

All notable changes to Silex (`silexc`) are documented in this file.

## [2.22.0] - 2026-12-31

- **M160** adds TLS 1.3 ALPN. The server selects its first shared protocol. The first close revokes access to the result.
- **M161a** verifies offline DER OCSP responses from a direct issuer or an authorized responder. **M161b** adds optional and required leaf stapling. Clients verify the staple before CertificateVerify.
- **M162** adds single-use linear client tickets and server tickets for `psk_dhe_ke`. Each connection uses fresh X25519 keys. No 0-RTT data is accepted. The caller must keep each ticket encryption nonce unique under its key.
- For an indirect linear `@enclave` argument passed by `sink`, the compiler emits `VolatileZeroize` on the moved-out argument storage immediately after the call returns. Earlier copied bindings are wiped at scope or function exit.
- **M163** checks 66 named source mutants in three lanes on both backends and pins 70 stack boundaries. The 44 external packages, 109 errors, two warnings, intrinsics and nine boot image digests are unchanged.
- Tests use local OpenSSL 3.5 peers and fixtures. They provide no machine-code timing proof or evidence of execution on physical AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware.

## [2.21.0] - 2026-12-31

- **M156** adds enclave HKDF-Expand-Label for SHA-256 and SHA-384. The new `SXSB` v1 format binds sealed data to an application context. Callers must prevent reuse of salt and nonce pairs and provide rollback protection.
- **M157** lets a TLS client authenticate a server by its SPIFFE URI SAN alone. It checks the issuing anchor before the client sends its mTLS certificate. Local close immediately ends access to the peer identity.
- **M158a** adds P-384 public key derivation and deterministic RFC 6979 signing with SHA-384. **M158b** adds TLS 1.3 scheme `0x0503` and `tls_server_step_with_key`.
- **Minor compatibility change.** External exhaustive `match` statements on `TlsSignKeyKind` without a wildcard arm must add `TlsSignKeyKind::EcdsaP384`.
- **M159** checks 53 named mutants in three lanes on both backends. It retains 29 stack ceilings and checks exact boundaries for 18 new or updated roots. CI and release jobs check the same five new test targets. The external dependency set, diagnostics, intrinsics and pinned boot images are unchanged.
- Tests use synthetic inputs, OpenSSL 3 and local TLS peers. They do not establish machine-code timing or execution on physical AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware.

## [2.20.0] - 2026-12-30

- **M152** completes the `@enclave` functions in `std.crypto`. `std.crypto.hash` adds streaming and one-shot SHA-256, SHA-384 and SHA-512 (`sha256_enclave*`, `sha384_enclave*`, `sha512_enclave*`), which need no capability, check the length limit and wipe their temporary copies. The caller wipes streaming states, clones and digests. `std.crypto.hkdf` adds `hmac_sha256_enclave`, `hmac_sha384_enclave`, `hkdf_expand_sha256_enclave` and `hkdf_expand_sha384_enclave` for `@enclave` messages and `info`. `std.crypto.aead` adds `aes128_gcm_open_enclave` and `aes128_gcm_seal_enclave`. The predicates `hkdf_sha256_input_ok`, `hkdf_sha384_input_ok` and `hkdf_expand_work_ok` give the limits.
- **M152 compatibility:** The existing HMAC and HKDF functions now have the same limits. They reject an input above 64 MiB, and an expand call that hashes more than 64 MiB in total. A failure clears the output.
- **M153** adds `verify_sev_snp_report_with_cert_table` (Milan, Genoa and Turin) and `verify_sev_snp_report_with_vlek_cert_table` (Milan and Genoa) to `std.tee`. They take the certificate table from an extended guest request. The caller must supply the ARK and a CRL. The functions never trust the `ark` and `crl` entries of the host, and reject a table that has both a VCEK and a VLEK.
- **M154** adds `tls_client_init_pinned_strict` and `tls_client_init_mtls_strict`, which require an explicit `serverAuth` extended key usage and reject `anyExtendedKeyUsage`. A client can now read the identity of the server with `tls_server_peer_spiffe_id` (strict clients only), `tls_server_peer_leaf_der` and `tls_server_peer_leaf_sha256`. They fail before the handshake completes, immediately after a local `tls_close`, and once the client processes an authenticated `close_notify` alert from the peer. The verification commitment now has a different value for each combination of mutual TLS and strict usage. `TlsWireBuf` keeps its size (108,416 B).
- **M155** adds a three-lane `SILEX_SIM_SEED` release gate with 78 named mutants in 8 groups. It also checks the stack calibration, the 12 ceilings of `v2.19.0` and 17 new ones, the pinned boot images, the release version and the CI lists. CI and the release run it. There are no new diagnostic codes, intrinsics or dependencies, and the pinned boot images have the same SHA-256 digests as before.
- **Verification limits:** The unmodified SEV-SNP guest compiles with the production `aes256_gcm_seal`. The deterministic interpreter has an instruction limit, so it runs a second build in which an AES-GCM stub checks its inputs and returns the answer that OpenSSL 3 computed. A host process then replays the exchange on both backends with the production cryptography and passes the captured pages to the certificate-table verifiers. No test runs the complete exchange in one guest. OpenSSL 3 signed the synthetic certificates, CRLs and reports in the tests. Nothing in this release was tested on physical AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware.

## [2.19.0] - 2026-12-30

- **M148** adds four functions to `std.crypto.aead` that keep the plaintext in `@enclave` memory: `aes256_gcm_open_enclave`, `aes256_gcm_seal_enclave`, `chacha20_poly1305_open_enclave` and `chacha20_poly1305_seal_enclave`. They need `cap Declassify`. `open` checks the tag before it decrypts, and clears the complete output on every failure. `seal` clears the ciphertext and the tag if an argument is invalid. The pure predicates `aead_gcm_bounds_ok`, `aead_chacha_bounds_ok` and `aead_block_len_ok` give the length limits. The existing AEAD functions do not change.
- **M149** adds SEV-SNP derived keys. `snp_channel_seal_key_request` and `snp_channel_open_key_response` exchange `MSG_KEY_REQ` and `MSG_KEY_RSP` version 1 on an `SnpGuestChannel`. The request must name one root key and must select the guest policy and the launch measurement. The 32-byte key goes directly to `@enclave` memory.
- **M149 compatibility:** `snp_channel_init` now rejects an all-zero VMPCK in constant time, and the channel records which type of response it waits for.
- **M150** makes the attestation checks stricter. The SEV-SNP chain verifiers reject any reserved bit in the report `FLAGS`. The VCEK verifiers also reject `MASK_CHIP_KEY` and an all-zero `chip_id`. The Blackwell verifier checks `flagsMask` `[10]` in `DiceTcbInfo` and rejects `MultiTcbInfoComp` (`2.23.133.5.4.8`) in every certificate. The SPDM parser accepts at most one opaque version entry (34), with a value of 0 to 2. New tests also pin the existing rejection of negative and non-minimal DER `INTEGER` values.
- **M150 compatibility:** The verifiers can now reject evidence that `v2.18.0` accepted, if it has one of these defects.
- **M151** adds a three-lane `SILEX_SIM_SEED` release gate with 138 named mutants in 8 groups. It also calibrates the stack budget, checks 12 stack ceilings on the `--dev`, `--release` and freestanding `--release` targets, and updates the ELF `.stack_sizes` reader and boot-image validator to accept clang 18/19 multi-section `.stack_sizes` linked to allocated `.rodata` jump tables while still requiring every record to resolve to a defined `STT_FUNC` in an executable `SHT_PROGBITS` section. CI and the release run it. There are no new diagnostic codes or dependencies, and the pinned boot images have the same SHA-256 digests as before.
- **Verification limits:** Tests ran the guest code on a deterministic instruction interpreter and used synthetic keys, messages and evidence that OpenSSL 3 sealed or signed. No AMD firmware has answered a key request. Nothing in this release was tested on physical AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware.

## [2.18.0] - 2026-12-30

- **M144** adds `tee_snp_take_vmpck` for freestanding SEV-SNP guests under `cap Unsafe`. It moves one VMPCK from the SEV-SNP secrets page into `@enclave` memory and wipes the slot, so a second call for the same key fails. The linker maps the secrets page as writable only for images that use the intrinsic. The pinned test images do not change: the default PVH image, the private SEV-SNP and TDX IGVM images with 1, 2 and 64 vCPUs, and the `v2.15.0` SEV-SNP shared-window image have the same SHA-256 digests as before.
- **M145** adds `tee_snp_extended_guest_request` (`0x8000_0012`), which also returns the host's certificate table, and the capability-free `core.tee::parse_snp_cert_table`. `snp_channel_seal_report_request_ex` can request a VLEK signature. `verify_sev_snp_report_with_vlek_chain` verifies a VLEK report offline for Milan and Genoa, with a pinned ARK, a mandatory ASVK CRL and an exact `csp_id`. It returns a separate identity type without a chip ID.
- **M145 compatibility:** `snp_channel_open_report_response` now rejects a report whose `SIGNING_KEY` field does not match the requested key. This also applies to `snp_channel_seal_report_request`, which requests a VCEK signature. The VCEK chain verifiers now reject a certificate with a `csp_id`.
- **M146** adds `tee_tdx_get_quote` for freestanding TDX guests under `cap Unsafe`. It submits a TDX `GetQuote` request in shared memory. The capability-free `core.tee::encode_tdx_get_quote_header` and `core.tee::parse_tdx_get_quote_header` handle the 24-byte header.
- **M147** adds a three-lane `SILEX_SIM_SEED` release gate with 125 named mutants in 16 groups, CI and release coverage, and three mandatory MLIR smoke checks that also run `mlir-translate`. There are no new diagnostic codes or dependencies.
- **Verification limits:** Tests ran the guest code on a deterministic instruction interpreter and checked synthetic evidence that OpenSSL 3 signed. CI verifies the MLIR with `mlir-opt` and `mlir-translate`. Nothing in this release was tested on physical AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware.

## [2.17.0] - 2026-12-29

- **M140** adds `tee_tdx_get_report` for freestanding TDX guests under `cap Unsafe`. It requests a local 1,024-byte `TDREPORT_STRUCT` for 64 bytes of report data. The compiler aligns the private buffers, clears the output on an error and wipes the buffers after each call. The object needs the linker symbol `__silex_tdx_report`, which only a TDX IGVM image provides.
- **M141** adds `tee_snp_guest_request`, which sends one prepared SEV-SNP guest message through the GHCB page of the calling vCPU. The new linear `SnpGuestChannel` in `std.tee` seals report requests and opens the responses with AES-256-GCM. It never reuses a sequence number, and retires on any authentication or binding failure. The caller supplies the VMPCK. Silex does not read it from the SEV-SNP secrets page.
- **M142** adds `verify_tdx_quote_v5_with_pcs_ex`. With an explicit opt-in, it reports a TD 1.5 quote with an `OutOfDate` launch TCB and an `UpToDate` current TCB as `TdxPcsAppraisalV5::RelaunchAdvised`, which carries a separate identity type. `verify_tdx_quote_v5_with_pcs` still rejects that quote. Both functions now also reject a current SVN with any lower byte in positions 2 to 15.
- **M143** adds a three-lane `SILEX_SIM_SEED` release gate with 15 named mutants, CI and release coverage, and two MLIR smoke checks. The gate interprets emitted guest instructions and checks synthetic signed evidence without physical TEE hardware. There are no new diagnostic codes or dependencies.

## [2.16.0] - 2026-12-29

- **M136** adds `tee_smp_run` for freestanding IGVM guests under `cap Unsafe`. It runs one worker on every vCPU, gives each vCPU a separate part of the output, and returns after all of them finish. Workers have a hard 12,288-byte stack limit. Nested dispatch, DMA, atomics, port I/O and external calls in a worker give `E0604`. Private IGVM images and shared-window images are byte-identical to `v2.15.0` if they use neither `tee_smp_run` nor `tee_snp_mmio_*`.
- **M137** gives each vCPU its own guarded GHCB page, so `tee_snp_mmio_*` works in `tee_smp_run` workers. Each AP negotiates, converts and registers its own page before its first worker. The intrinsics reject an output or a device address that overlaps any GHCB or guard page. SEV-SNP images that call `tee_snp_mmio_*` have different bytes from `v2.15.0`, because of the per-vCPU GHCB descriptors and `ghcb_init`.
- **M138** accepts TD 1.5 quotes whose launch and current SVNs name different TDX module versions. Each version is appraised against its own signed identity, and both must be `UpToDate`. Downgrades are rejected. New methods on `VerifiedTdxPcsIdentityV5` report both versions and whether the module changed.
- **M139** adds a three-lane `SILEX_SIM_SEED` release gate with 13 named mutants, CI and release coverage, an SMP MLIR smoke check and updated CLI help. The gate interprets emitted guest instructions and checks synthetic signed quotes without physical TEE hardware. There are no new diagnostic codes or dependencies.

## [2.15.0] - 2026-12-29

- **M132** adds eight `tee_snp_mmio_{read,write}_{u8,u16,u32,u64}` intrinsics for freestanding x86-64 SEV-SNP guests under `cap Unsafe`. The IGVM linker reserves one shared GHCB page only for an image that uses them. The boot stub negotiates the GHCB protocol, converts and registers the page, and terminates the guest on any unexpected reply.
- **M133** adds `core.tee::parse_tdx_quote_v5` and the sealed `std.tee::verify_tdx_quote_v5_with_pcs` for TD 1.0 and TD 1.5 quotes. The TD 1.5 policy requires an `UpToDate` result for both TCB SVNs and checks the service TD measurement. Quotes from a migratable TD are rejected.
- **M134** adds `--boot-vcpus=<1..64>` for IGVM images. Only the bootstrap processor (BSP) runs `silex_main`. Each application processor (AP) parks on a private stack behind an unmapped guard page. Images with one vCPU are byte-identical to `v2.14.0`.
- **M135** adds a three-lane `SILEX_SIM_SEED` release gate with named mutants, CI and release coverage, an SNP MMIO MLIR smoke check, a pin on the diagnostic inventory (109 errors and 2 warnings) and updated CLI help. The gate interprets emitted guest instructions without physical TEE hardware. There are no new diagnostic codes or dependencies.

## [2.14.0] - 2026-12-28

- **M128** adds `fs_read_enclave_strict` for whole-file reads into enclave memory. It checks the open descriptor before and after the read, clears the unused tail on success and wipes the destination on failure. Metadata checks cannot authenticate file contents.
- **M129** converts IGVM DMA pages before `silex_main` with SEV-SNP GHCB MSR PSC or TDX MapGPA. Shared-window images terminate on `#VC` or `#VE`. Private boot images retain their previous hashes.
- **M130** adds eight `tee_tdx_mmio_{read,write}_{u8,u16,u32,u64}` intrinsics for freestanding x86-64 TDX guests under `cap Unsafe`. The embedded `core.tee` module remains capability-free.
- **M131** adds a three-lane `SILEX_SIM_SEED` release gate, mutation checks, CI and release coverage, and updated CLI help. The gate interprets emitted guest instructions without physical TEE hardware. There are no new diagnostic codes or dependencies.

## [2.13.0] - 2026-12-28

### Confidential CUDA Activation, IGVM Shared Windows & AVX-512 VNNI (M124–M127)

- **Confidential CUDA activation (M124):**
  - Added `silex_gpu_session_activate_confidential` and
    `silex_gpu_cc_policy_t` to host ABI v2. Compile the CUDA runtime with
    `SILEX_NVML_PATH` and `SILEX_GPU_CUDA_ENABLE_CONFIDENTIAL_COMPUTE`, and link
    the object of `runtime/silex_gpu_cc_verifier.sx`. Other builds and the other
    runtimes still refuse confidential compute.
  - The runtime reads the system clock, generates a fresh nonce, collects the
    evidence and calls the pure-Silex verifier. It creates the CUDA context only
    for accepted evidence, then checks the device state, UUID and PCI address
    again before it publishes the context.
  - A context-fatal error, a failed context pop or destroy, or a failed wipe
    quarantines every confidential session in the process. A healthy session can
    still close, which wipes and frees its memory.
- **IGVM shared windows (M125):**
  - `--boot-mmio` and `--boot-dma-shared` now work with `--boot-format=igvm` for
    SEV-SNP and TDX. Windows can lie anywhere from 16 MiB to 2^47. Leaf entries
    are shared and never executable, and all page tables stay private.
  - The image does not measure or initialize the windows. The host controls the
    initial DMA contents, so treat them as untrusted. The host must convert the
    DMA range to shared memory before entry. Port I/O still gives `E0604`.
- **`--cpu-profile=x86-64-avx512-vnni` (M126):**
  - The signed 8-bit and Q4 dot products lower to 128-bit EVEX `vpdpbusd` with a
    bias correction on hosted Linux x86-64 release builds. Clang 18 or later is
    required (`E0603`).
  - The baseline startup guard checks every CPUID bit before it executes
    `XGETBV`, then requires all bits of XCR0 mask `0xE6`. `silexc verify` binds
    the profile to startup flag `1 << 13` (`E0607`).
- **Seeded release gate (M127):**
  - Added `m127_v213_fuzz_gate`. Lane 1 compares both backends of the verifier
    with an explicit verdict for 404 evidence cases, and runs 384 activation
    scenarios with injected faults over mock drivers. Lane 2 walks the page tables of 42 IGVM images and
    checks 66 rejected configurations. Lane 3 runs the emitted VNNI IR with a
    portable model of `vpdpbusd`, disassembles the code and simulates CPUID and
    XCR0 values.
  - CI and release workflows run M124–M127.
- **Verification limits:** The CUDA runtime is tested with mock libcuda and mock
  NVML. IGVM images are parsed, not booted. `vpdpbusd` is checked by a portable
  model and cross-target disassembly. No physical GPU, SEV-SNP or TDX host, or
  AVX-512 VNNI CPU was used.
- All ten workspace packages are version `2.13.0`. The lockfile still has 44
  external packages.

## [2.12.0] - 2026-12-28

### Strict Read-Only Snapshots, Full-Edge GPU CRLs, Vulkan 1.2 Host Runtime & AVX-VNNI-INT8 (M120–M123)

- **Strict snapshots and full-edge GPU revocation (M120):**
  - Added `fs_mmap_ro_strict(sink h, max_bytes)`. It checks the open file's
    metadata before and after the copy. The file must be regular, have exactly
    one link, belong to root or the effective user, and have no group or other
    write bit, setuid bit or setgid bit. A violation, or a change in the
    observed metadata, gives EPERM. The two observations do not authenticate
    the bytes and do not exclude every concurrent writer. `fs_mmap_ro` is
    unchanged.
  - Added `std.crypto.x509::x509_attest_gpu_pem_chain_v2` and
    `std.tee::verify_gpu_evidence_v2`, which returns a sealed
    `VerifiedGpuIdentityV2`. The caller names each issuer edge that needs a CRL
    in `required_edge_mask` and supplies exactly those CRLs in order from the
    root to the leaf. The root edge is mandatory. Compare `covered_edge_mask()`
    or `all_edges_covered()` with your policy, because edges outside the mask
    are not checked for revocation. The maximum call chain stack is `56,592 B`
    on both backends. The v1 and Blackwell verifiers are unchanged.
- **SPIR-V ABI records and the Vulkan 1.2 host runtime (M121):**
  - `--emit=spv-bin` now embeds one `silex.spv.abi.v2` record per kernel in the
    validated module and marks read-only slice bindings `NonWritable`.
    `spirv_sha256` covers the records.
  - Added `runtime/silex_gpu_rt_vk.c`, an opt-in host C runtime for host ABI v2
    on 64-bit Linux. It loads only SPIR-V modules and only ordinary sessions.
    Each 1, 2, 4 or 8-byte element occupies one 8-byte storage word. A failure to
    end command recording, a failed submission, queue wait or wipe poisons the
    session and quarantines the instance, the device and the loader.
  - The host must authenticate the module against a trusted `spirv_sha256`
    before it loads the module. The runtime's checks do not sandbox arbitrary
    shaders.
- **`--cpu-profile=x86-64-vnni-int8` (M122):**
  - The signed 8-bit and Q4 dot products lower to 128-bit `vpdpbssd` on hosted
    Linux x86-64 release builds. Clang 16 or later is required (`E0603`). Other
    targets and `--dev` give `E0604`.
  - The startup guard is baseline code. It checks the x86-64-v3 feature set,
    OSXSAVE and XCR0, and CPUID leaf 7 subleaf 1 EDX bit 4 before user code
    runs. `silexc verify` binds the profile to bit `1 << 12` of the embedded
    startup flags (`E0607`).
- **Seeded release gate (M123):**
  - Added `m123_v212_fuzz_gate`. Lane 1 replays 240 evidence mutations through
    an exported C entry. It runs 60 snapshot files and 13 evidence controls in
    Silex executables with the `Sandbox` grant. Lane 2 checks 113 policy cases,
    each with an explicit verdict, and the verifier stack. Lane 3 runs 82 isolated Vulkan faults, eight seeded call
    sequences and a tampered SPIR-V corpus, then disassembles the VNNI profile.
    Lanes 1 and 2 compare the complete result bytes of both backends with each
    other and with the expected record. Rust does not verify the X.509 and SPDM
    signatures again.
  - CI and release workflows run M120–M123. The strict GPU job installs
    `<vulkan/vulkan.h>` and fails if the header or a SPIR-V tool is missing.
- **Verification limits:** The Vulkan runtime is tested against a mock driver.
  The mock does not interpret SPIR-V. In the strict Linux jobs, the runtime also
  parses modules from the real SPIR-V toolchain, still with the mock driver.
  `vpdpbssd` is checked by cross-target disassembly and the CPU guard by
  simulated CPUID values. No physical GPU, TEE or AVX-VNNI-INT8 CPU was used.
- All ten workspace packages are version `2.12.0`. The lockfile still has 44
  external packages.

## [2.11.1] - 2026-12-28

- Fixed F-031. Rechecking shared dependencies no longer causes false E0805
  errors in large workspaces. Each module check has its own limit for type
  annotations and layout checks. Alias expansion and generic instantiation
  still share the build-wide limit.

## [2.11.0] - 2026-12-28

### NVIDIA Blackwell 5-Cert `DiceTcbInfo` GPU Verifier, `F-028` Delegated `inout` Diagnostic, IGVM v1 Intel TDX Private-RAM Boot Emitter, AMD SEV-SNP v5, Offline Signed Intel PCS Verifier, `--emit=spv-bin` & 3-Lane Fuzz Gate (M115–M119)
- **NVIDIA Blackwell `DiceTcbInfo` (`2.23.133.5.4.1.1`) GPU Verifier & `F-028` Diagnostic (M115):**
  - Preserved Hopper `x509_attest_gpu_pem_chain`, `VerifiedGpuIdentity`, `verify_gpu_evidence_v1`, and live TLS (`TlsWireBuf` `108,416 B`) 100% unchanged.
  - Added `std.crypto.x509::x509_attest_blackwell_gpu_pem_chain` enforcing an exact 5-certificate P-384 chain (`Leaf <- On-Die BROM <- Device Identity CA <- Intermediate CA <- Root CA` byte-matched to `trusted_nvidia_root_der`), full validity/path/KeyUsage checks across all 5 certs including the pinned root (`cRLSign` required on `chain[3]`/`chain[4]`, not `chain[1]` BROM), mandatory complete direct dual CRLs (`root_crl_der` covering `chain[3]`, `intermediate_crl_der` covering `chain[2]`; BROM/leaf revocation is explicitly documented as uncovered by NVIDIA's offline PKI), strict leaf `DiceTcbInfo` (`2.23.133.5.4.1.1`, rejecting `.5.4.1` and `.5.4.5` on all 5 certs) with `[6]` 1–2 SHA-384 FWIDs (requiring all-zero `fwids[1]` when present) and `[7]` DICE operational flags (allowing bit 0 `notConfigured` / canonical empty `87 01 00`, rejecting `notSecure`/`recovery`/`debug`).
  - Added sealed `std.tee::VerifiedBlackwellGpuIdentity` (9 read-only methods including `envelope_sha256`) and `verify_blackwell_gpu_evidence_v1` (SPDM 1.1 only, rejecting SPDM 1.2 and `NVDAOD` opaque v2, `55,520 B` max stack on `--dev` and `--release`).
  - Closed `F-028`: when `inout` parameter(s) are the sole reason a delegated `RootCap` service call fails `E0503_MANIFEST_CAP_DENIED`, `silex-typeck` names the exact offending `inout` parameter(s) and overrides the manifest-grant `suggested_fix` with local-buffer + minimal-return guidance, while keeping unrelated `E0503` diagnostics free of misleading manifest hints (`m115_blackwell_gpu_f028`).
- **Pure-Rust IGVM v1 Intel TDX Private-RAM Guest Boot Emitter (M116):**
  - Enabled `--boot-format=igvm --boot-tee=tdx` alongside `--boot-tee=sev-snp` (strictly freestanding `x86_64-unknown-none-elf --release`), keeping both `--boot-mmio` and `--boot-dma-shared` strictly rejected (`E0604`) under IGVM and enforcing final-op `pio_*` rejection in `native.rs` across imported helpers.
  - Added unified overflow-checked half-open `[start, end)` physical range validation (`E0609_BOOT_IMAGE_LINK_FAILED`) and single-vCPU IGVM v1 TDX emission (`platform_type = 3`, `shared_gpa_boundary = 1 << 47`, `TdxPolicy = 0x2` `sept_ve_disable`, zero `VP_CONTEXT`/`TD_HOB`/`MEMORY_MAP`, measured BFV reset page `0xFFFF_F000` jumping from `0xFFFF_FFF0` to low-RAM 32→64 startup that issues `TDG.VP.INFO` checking `VCPU_INDEX == 0` / `GPAW == 48` / `DEBUG == 0` / `SEPT_VE_DISABLE == 1` before touching `RSP`, stack-free AP park + `ReportFatalError` `RCX = 0x1C00` / `R11 = 0x10003` + `cli; jmp $`, zero `hlt`), preserving byte-identical `12,288 B` PVH and `65,536 B` private SEV-SNP IGVM baselines (`m116_igvm_tdx_boot`).
- **AMD SEV-SNP Report v5 & Pure-Silex Offline Signed Intel PCS Collateral Verifier (M117):**
  - Extended `core.tee::parse_sev_snp_report` and `std.tee::VerifiedSevSnpIdentity` for AMD SEV-SNP Report v5 (exact ABI v1.58 offsets: `LAUNCH_MIT_VECTOR` `0x1F8..0x200`, `CURRENT_MIT_VECTOR` `0x200..0x208`, v5-only zero check on `0x208..0x2A0`, leaving `REPORT_ID_MA` `0x160..0x180` untouched; `verified_snp_launch_mit_vector` / `verified_snp_current_mit_vector` accessors; `43,648 B` max stack; note legacy `verify_sev_snp_report_with_vcek` / `_with_chain` share `parse_sev_snp_report` and also admit v5 without family/model filtering — prefer `_with_chain_ex`).
  - Added single-pass `std.json::json_object_get_range(let b, let key) -> Option[JsonByteRange]` built directly on iterative `parse_json`.
  - Added `std.crypto.x509` Intel TCB Signing 2-cert PEM verifier (exact single-attribute `CN = Intel SGX TCB Signing`, reusing single Root CRL `intermediate_crl_der`) and PCK SGX `1.2.840.113741.1.13.1` extraction (16 SGX TCB components, `PCESVN`, `PCEID`, `FMSPC`, SGX Types 0–2), plus distinct sealed `std.tee::VerifiedTdxPcsIdentity` (19 `verified_tdx_pcs_*` accessors including `rtmr0..3` and eval-data-numbers) and `verify_tdx_quote_v4_with_pcs` (`81,472 B` max stack on `--dev` and `--release`, ordered first-match `tcbLevels` across QE/platform/module identities for both `svn[1] == 0` and `svn[1] > 0`, raw `REPORTBODY` `MISCSELECT`/`ATTRIBUTES`/`SEAM` masking, `m117_snp_v5_intel_pcs`).
- **Validated Binary SPIR-V Emission (`--emit=spv-bin`) & ABI v2 CUDA Hardening (M118):**
  - Added `--emit=spv-bin` requiring `mlir-translate --no-implicit-module --serialize-spirv` + `spirv-val --target-env vulkan1.2` + Rust SPIR-V 1.5 header validation (`0x07230203` / `0x00010500`, `>= 20 B`, 4-byte aligned, `block_x <= 1024`, `E0605_CODEGEN_ERROR` and zero published files on failure), emitting `<stem>.spv` + deterministic `<stem>.spv.bin.gpu.json` (`schema_version: 2`, `format: "spirv-binary"`, `spirv_version: "1.5"`, `spirv_sha256`, `required_vulkan_version: "1.2"`, `required_features`), classifying `spv-bin` as a GPU target in `native.rs`, and enforcing live tool-backed verification in both `.github/workflows/ci.yml` and `.github/workflows/release.yml` (preserving `--emit=spv` unchanged).
  - Preserved `SILEX_GPU_RT_ABI_VERSION 2u` and `REAL + CONFIDENTIAL` `ATTESTATION_REQUIRED` compute blocks in `runtime/silex_gpu_rt_cuda.c`, adding explicit regression coverage for all 11 blocked compute ops post-attestation, wipe-enqueue/wipe-sync poison quarantine, and protection-label rejections (`m118_spv_bin_gpu_hardening`).
- **3-Lane `SILEX_SIM_SEED` Dual-Backend Fuzz Gate & `v2.11.0` Release Gate (M119):**
  - Added `m119_v211_fuzz_gate` (500 Lane 1 mutations + Lane 2 validly re-signed single-field policy matrix across Blackwell, SEV-SNP v5, and Intel PCS with dual-backend `--dev`/`--release` digest parity + 8 Lane 3 seeded IGVM v1 TDX/SEV-SNP images + pinned baseline checks), bumped workspace/CLI to `2.11.0` with zero external `Cargo.lock` drift (`44` external crates) and `#![forbid(unsafe_code)]`, updated CI/release/docs/`skills/silex/SKILL.md`, and cleared pre-teardown cross-family audits (`0C / 0H`).

## [2.10.0] - 2026-12-28

### Hopper SPDM 1.1 GPU Attestation, Pure-Rust IGVM v1 SEV-SNP Guest Boot Emitter, AMD Turin & Mandatory Intel Dual-CRL Verification, `tee_tdcall_rtmr_extend` & 3-Lane `SILEX_SIM_SEED` Fuzz Gate (M110–M114)
- **Pure-Silex NVIDIA Hopper Confidential Computing SPDM 1.1 Verification (M110):**
  - Added freestanding `core.tee::UnverifiedSpdmMeasurementReport` and `core.tee::parse_spdm_measurement_report_v1` validating DMTF SPDM 1.1 `GET_MEASUREMENTS` (`37 B`) + `MEASUREMENTS` (`234..=8192 B`, `1..=64` DSP0274 blocks, NVIDIA Opaque Data v1 with exact count `1` of type `20` 48-byte FWID, exact `96 B` raw big-endian ECDSA P-384 signature tail).
  - Added `std.crypto.ecdsa::ecdsa_p384_sha256_verify_der`, a dedicated GPU-only rolling `2 × 4,096 B` PEM chain decoder (`1..=5` certs, strict RFC 4648 base64, accepting missing trailing newline, leaving `std/tee.sx:285` `pem_cert` and live TLS untouched), GPU-only P-384/SHA-256 or SHA-384 complete direct CRL enforcement (RFC 5280 §5.3 rejecting delta `2.5.29.27`, IDP `2.5.29.28`, indirect `2.5.29.29`, and unknown critical CRL/entry extensions even on non-target serials), exact Hopper leaf `2.23.133.5.4.1` FWID + `chain[1]` SPKI verification, and sealed `std.tee::VerifiedGpuIdentity` + `verify_gpu_evidence_v1` (`55,168 B` max stack on `--dev` and `--release`; `m110_gpu_spdm_verify`; NVIDIA Blackwell `TcbInfo` multi-FWID deferred to `v2.11.0+`).
- **Pure-Rust Freestanding IGVM v1 SEV-SNP Guest Boot Emitter (M111):**
  - Extended `--boot-format` to accept `pvh|multiboot2|igvm` and added `--boot-tee=sev-snp` (required iff `--boot-format=igvm`; forbidden with `pvh`/`multiboot2`/omitted; `--boot-tee=tdx`, `--dev`, non-`x86_64-unknown-none-elf`, and any CLI or `silex.toml` `[build]`/`[boot]` MMIO/DMA windows rejected with `E0604_UNSUPPORTED_TARGET`).
  - Added `crates/silex-codegen-mlir/src/boot_image/igvm.rs` emitting pinned IGVM v1 (`format_version = 1`, 24 B fixed header + IEEE CRC-32, `SUPPORTED_PLATFORM` SEV-SNP, `GUEST_POLICY = 0x30000`, `PAGE_DATA` measured + `.bss`/stack zero pages + `SECRETS`/`CPUID` GPAs inside `[0x100000, 0x1000000)`, unmapped stack guard page, C-bit 51 W^X identity page tables, accessed-bit GDT + 32-gate 64-bit IDT pointing to a zero-`hlt` GHCB MSR termination stub, and `VP_CONTEXT` `length = 20` + 4 zero pad bytes pointing to a 4 KiB SEV-SNP VMSA at `0xFFFFFFFFF000` with `EFER = 0x1D00`, `CR4 = 0x0660`, `CR0 = 0x80010033`, `SEV_FEATURES = 1`), preserving exact `12,288 B` default PVH (`m111_igvm_boot`).
- **Generation-Tagged AMD Turin & Mandatory Dual-CRL Intel TDX Verification (M112a):**
  - Preserved `verify_sev_snp_report_with_chain` and `verify_tdx_quote_v4` 100% unchanged.
  - Added `SEV_SNP_GEN_MILAN_GENOA = 0u8`, `SEV_SNP_GEN_TURIN = 1u8`, and `std.tee::verify_sev_snp_report_with_chain_ex` supporting AMD Turin (`version == 3`, family `0x1A` model `<= 0x1F`, `structVersion = 1`, raw 8-byte `hwID`, `chip_id[8..64] == 0`, `fmcSPL` `.1.3.9`, bitmask OID presence preventing duplicates, 5-component rollback checks, complete direct ASK CRL, `43,296 B` max stack).
  - Added `std.tee::verify_tdx_quote_v4_with_crls` requiring BOTH complete direct `pck_crl_der` (under Intermediate CA) AND `intermediate_crl_der` (under caller-pinned Intel Root CA) while unconditionally enforcing `expected_qe_mrsigner`, `min_qe_svn`, `mrsignerseam == 0`, and `TEE_TCB_SVN` policy (`70,928 B` max stack, `m112a_tee_turin_crl`).
- **Freestanding `tee_tdcall_rtmr_extend` Intrinsic (M112b):**
  - Added parameterless `cap Unsafe`, `@host`-only `tee_tdcall_rtmr_extend(copy rtmr_idx: u64, let digest: Slice[u8]@host) -> u64` (`TDG.MR.RTMR.EXTEND` leaf `2`, keeping generic `tee_tdcall` leaf `2` strictly rejected) restricted to freestanding `x86_64-unknown-none-elf --release` (`E0604` elsewhere): pre-call guard returning `u64::MAX` on `rtmr_idx > 3 || digest.len != 48` before any `digest` load, static entry-block 112 B 16-aligned local tracked in `.stack_sizes` rounded to 64 B, zeroed `R8..R11`, `tdcall` (`66 0f 01 cc`), and unconditional non-elidable 64-byte volatile zeroing on every returning path (requires caller's freestanding TDX runtime to provide a private identity-mapped stack VA == GPA; independently soundness-audited by `Claude Opus 5.6 --effort high`, `m112b_tdcall_rtmr`).
- **3-Lane `SILEX_SIM_SEED` Dual-Backend Fuzz Gate & `ROADMAP.md` Reconciliation (M113):**
  - Added `m113_v210_fuzz_gate` exercising 500 Lane 1 SPDM/PEM/Turin/Dual-CRL mutations across Cranelift (`--dev`) and LLVM (`--release`), 154 Lane 2 validly re-signed single-field policy-violation cases (with positive controls, component-vs-packed Turin rollbacks, per-slot CRL issuer isolation, and critical delta/IDP CRLs), and 8 Lane 3 seeded IGVM v1 SEV-SNP structural images, and reconciled `docs/ROADMAP.md` through `v2.10.0` + `v2.11.0` planned scope.
- **Release Gate, CI & Documentation Parity (M114):** Bumped workspace and CLI version to `2.10.0`, registered `m110`–`m113` plus `mlir-opt` validation for `tee_tdcall_rtmr_extend` in `.github/workflows/{ci,release}.yml`, preserved `#![forbid(unsafe_code)]` across all 10 compiler crates and zero external `Cargo.lock` drift (`44` external / `54` total crates), verified byte-identical `12,288 B` default PVH and `par_q4_matmul` (`70,168 B`) zero-regression benchmarks, updated all docs and `skills/silex/SKILL.md`, and cleared pre-teardown cross-family audits (`0C / 0H`).

## [2.9.0] - 2026-12-28

### Full Offline TEE Chain Verification, `dma_*_pod` Privacy Hardening, SPIR-V-MLIR ABI v2 Metadata, Attest-Only NVML CC Bridge, Freestanding `x86_64` TEE Intrinsics & Labeled TEE Fuzz Gate (M105–M109)
- **Full Pure-Silex TEE Chain Verification & `dma_*_pod` Privacy Tightening (M105):**
  - **Breaking/Soundness Tightening (`E0308_PRIVATE_FIELD`):** `dma_read_pod` and `dma_write_pod` now reject foreign private struct type names, foreign private fields (direct, nested, and inside arrays), and private phantom type arguments across generic and non-generic calls (using a fresh per-call visibility context and exhaustive `Ty` matching in `silex-typeck/src/layout.rs`). Payloads passed to generic DMA helpers (`core.dma_ring`, `core.dma_mpsc`) must declare `pub struct` and `pub` fields (`benchmarks/systems/dma_descriptor_ring.sx`, `m39.rs`, `m103_tee_attest.rs` updated).
  - Added a private attestation X.509/CRL profile (`x509_attest_parse_cert`, `x509_attest_verify_sig`, `x509_attest_verify_crl`) in `std.crypto.x509` leaving TLS `x509_parse_cert`/`X509ChainVerifier`/`x509_verify_crl` 100% unchanged, supporting ONLY the three documented silicon ASN.1 encodings (57-byte + 52-byte RSA-PSS-SHA384 params, serial `0` VCEK, 21-octet positive serials + non-critical subject `2.5.29.31` on CRL verification) while enforcing mandatory critical CA `BasicConstraints`, unique extension OIDs, and fail-closed unknown critical extension rejection.
  - Added `std.tee::verify_sev_snp_report_with_chain` (AMD Milan/Genoa ARK→ASK→VCEK chain against caller-pinned `trusted_ark_der`, optional ARK-issued ASK CRL, exact `.1.1`/`.3.1`/`.3.2`/`.3.3`/`.3.8`/`.4` raw 64-byte `hwID` VCEK extensions, `SIGNING_KEY == VCEK`, `40,064 B` max verifier stack).
  - Added sealed `std.tee::VerifiedTdxIdentity` (zero `pub` fields, private `Seal` enum, non-`#[repr(C)]`, read-only `verified_tdx_*` accessors) and `verify_tdx_quote_v4` enforcing caller QE policy (`expected_qe_mrsigner`, `ISVPRODID == 2`, `min_qe_svn`, SGX `DEBUG == 0`), exact `TEE_TCB_SVN[1]` module-version equality + component-wise `>=` on `[0]` & `[2..16]`, zero `td_attributes` low byte / `mrsignerseam` / `seam_attributes`, strict LF/64-char concatenated PEM (2-cert, 3-cert byte-matched to pinned root, optional trailing NUL), PCK leaf `KeyUsage.digitalSignature && !keyCertSign` + SGX OID `1.2.840.113741.1.13.1`, optional 21-octet-serial PCK leaf CRL, and BE ECDSA P-256 verification on both quote and QE report (`65,680 B` max verifier stack, `m105_tee_chains_dma`).
- **SPIR-V-MLIR ABI v2 Metadata Parity & Attest-Only Opt-In NVML CC Bridge (M106):**
  - Emits deterministic `<stem>.spv.gpu.json` (`schema_version: 2`, `format: "spirv-mlir"`, `mlir_sha256`, single `local_size_x`, `storage_stride_bytes: 8`, typed flattened bindings) alongside `--emit=spv` (distinct from PTX `<stem>.gpu.json` under `--emit=ptx,spv`), rejects constant `block_x > 1024`, and leaves `sim.c` unchanged (`SILEX_GPU_MODULE_SPIRV` remains `UNSUPPORTED`).
  - Published `SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES` (`13364u`) in `include/silex_gpu_rt.h` (ABI v2 binary-compatible) and added an opt-in (`#ifdef SILEX_NVML_PATH`) attest-only NVML Confidential Computing evidence bridge in `runtime/silex_gpu_rt_cuda.c`: exact upstream `nvml.h` struct `_Static_assert` sizes/offsets (`12` / `12,332` / `9,224 B`), runtime absolute-path check before `dlopen(..., RTLD_NOW | RTLD_LOCAL)`, PCI Bus ID binding (`cuDeviceGetPCIBusId` → `nvmlDeviceGetHandleByPciBusId_v2`), strict fail-closed MIG rejection (`NVML_SUCCESS && cur == 0 && pend == 0` checked on open and attest), PROD-only CC state (`environment == 2 && ccFeature == 1 && devToolsMode == 0`), single-read local nonce copy, `ctx == NULL` dispatch gate blocking all 11 non-attest ops with zero CUDA calls, `SILEX_GPU_ERR_CAPACITY` (`*out_len = 0` + buffer zeroing), and canonical `SXGA` v1 serialization (mock-verified on macOS/Linux; default build without `SILEX_NVML_PATH` remains 100% identical to `v2.8.0`, `m106_gpu_cc_spirv`).
- **Freestanding `x86_64` Privileged TEE Intrinsics (M107):**
  - Added three parameterless `cap Unsafe` (`E0502_MISSING_CAP`), `@host`-only (`E0401_SPACE_MISMATCH`) intrinsics restricted strictly to freestanding `x86_64-unknown-none-elf --release` (where `noredzone` is guaranteed; `E0604_UNSUPPORTED_TARGET` on hosted, `x86_64-unknown-linux-gnu --freestanding`, non-`x86_64`, Cranelift `--dev`, WASM, GPU, and direct non-freestanding LLVM emitters): `tee_vmgexit(ghcb_msr) -> u64`, `tee_pvalidate(vaddr, size_2m, validate) -> u32` (bit 31 = `CF` RMP-not-updated failure), and leaf-allowlisted `tee_tdcall(leaf, rcx, rdx, r8, r9, inout out) -> u64` (`{1: TDG.VP.INFO, 3: TDG.VP.VEINFO.GET, 4: TDG.MR.REPORT, 6: TDG.MEM.PAGE.ACCEPT}`, `out.len < 6` pre-check with zero writes, zero-init `R10`/`R11`, post-call `RAX != 0` zeroing of `out[0..6]`, verified via `llvm-objdump` exact encodings and LLVM IR checks; hardware execution and `--boot-tee` IGVM boot deferred to `v2.10.0`, `m107_tee_intrinsics`).
- **Pure-Silex `SXGA` v1 Evidence Parser & Labeled `SILEX_SIM_SEED` TEE Fuzz Gate (M108):**
  - Added freestanding-safe `core.tee::UnverifiedGpuEvidence` and `core.tee::parse_gpu_evidence_v1` (strict framing `54..=13364 B`, `"SXGA"`, `version == 1`, `1..=8192 B` report, `1..=5120 B` cert chain, zero trailing garbage; `VerifiedGpuIdentity` / SPDM 1.1 verification deferred to `v2.10.0`).
  - Added `m108_tee_evidence_fuzz` verifying end-to-end mock-NVML `silex_gpu_attest` → `core.tee::parse_gpu_evidence_v1` and running 350 labeled `SILEX_SIM_SEED`-seeded positive, structural-only, framing, PEM, OID, rollback, revocation, and re-signed policy-violation cases across all 7 `core.tee`/`std.tee` entry points with 100% bit-exact 64-bit field-digest parity between Cranelift (`--dev`) and LLVM (`--release`).
- **Release Gate, CI & Documentation Parity (M109):** Bumped workspace and CLI version to `2.9.0`, registered `m105`–`m108` across `.github/workflows/{ci,release}.yml` (Linux + macOS), preserved `#![forbid(unsafe_code)]` across all 10 compiler crates and zero external `Cargo.lock` drift (`44` external / `54` total crates), verified byte-identical `12,288 B` default PVH and `par_q4_matmul` zero-regression benchmarks, updated all docs and `skills/silex/SKILL.md`, and cleared pre-teardown cross-family `Claude Opus 5.6 --effort high` soundness audits (`0C / 0H`).

## [2.8.0] - 2026-12-27

### Synchronous GPU Runtime ABI v2, Host-C CUDA Backend (Mock-Verified), PVH Uncached MMIO / `core.virtq` & Sealed `std.tee` Attestation (M100–M104)
- **Synchronous PTX-Only GPU Runtime ABI v2 & `--emit=ptx` Signature Contract (M100):**
  - Bumped `include/silex_gpu_rt.h` to `SILEX_GPU_RT_ABI_VERSION 2u` (`silex_gpu_rt_init(1u)` returns `SILEX_GPU_ERR_ABI_MISMATCH`), added status codes `13..18` (`MODULE_INVALID`, `KERNEL_NOT_FOUND`, `LAUNCH_INVALID`, `ATTESTATION_REQUIRED`, `DEVICE_FAULT`, `SESSION_POISONED`), `device_ordinal` on `session_open`, `module_load`/`unload`, `kernel_get`, `launch`, `stream_sync`, `buffer_wipe`, and `attest`, and enforced `buffer_alloc(0)` -> `INVALID_ARG`.
  - Recorded typed per-parameter GPU metadata in `silex-ir/src/lower.rs::signature`, emitted line-anchored `// silex.abi.v2 <entry> block=<req>:<max>:<warp> <tok0>,...` comments + deterministic `<stem>.gpu.json` (`schema_version: 2`, `ptx_sha256`, no `protection` field) on `--emit=ptx`, and rejected constant `block_x > 1024` at PTX emission.
  - Upgraded `crates/silexc/src/sim.c` to a unified generational handle table (`UINT32_MAX` permanent slot retirement, cascading unload/close retirement, decoy `/*` and duplicate `.entry` rejection, consecutive `arg0..argN` enforcement, exact slice kind/width/block/protection/non-aliasing validation, output zeroing on every error path), with valid `SIM` launches returning `SILEX_GPU_ERR_UNSUPPORTED` without mutating buffers (`m100_gpu_rt_abi_v2`, updated `m20`).
- **Host-C CUDA Driver API Backend (`runtime/silex_gpu_rt_cuda.c`, Mock-Verified, M101):**
  - Added standalone opt-in C11 host backend (`-std=c11 -Wall -Wextra -Werror`, zero CUDA SDK headers, compile-time `#error` + runtime absolute-path check before `dlopen(..., RTLD_NOW | RTLD_LOCAL)`, all 20 required CUDA driver symbols verified at init).
  - Enforced `SIM` -> `UNSUPPORTED`, `REAL + CONFIDENTIAL` -> unconditional `ATTESTATION_REQUIRED` in `v2.8.0`, exact per-thread CUDA context stack discipline (`cuCtxCreate_v2`+`cuCtxPopCurrent_v2` on open, push/pop on every op, pop-before-`cuCtxDestroy_v2` on close), zero-initialized allocations, mandatory synchronous wipe before `cuMemFree_v2`, and uniform session poisoning + allocation/library quarantine on any drain/sync/wipe/pop/context-fatal error (skipping `cuMemFree_v2` and `cuCtxDestroy_v2` through `rt_shutdown`).
  - Added deterministic mock-`libcuda` CI gate (`m101_gpu_cuda_backend`) verifying real context stack preservation, 0xA5 alloc zeroing, mandatory wipe-before-free, end-to-end `silexc --emit=ptx` launch packing across 64 words, concurrent mutex overlap detection, all 20 missing-symbol checks, ABI v2 negative vectors, and fresh-process quarantine fault injection (verified on macOS and Linux via mock `libcuda`; physical GPU execution not yet tested).
- **PVH Uncached MMIO Windows, `--boot-dma-shared`, Exhaustive `mmio_*` / `pio_*` & Linear `core.virtq` (M102):**
  - Added repeatable `--boot-mmio <base>:<size>` and optional `--boot-dma-shared=<size>` (CLI + `[boot]` manifest, cache-keyed, rejected in vendored manifests, `E0604` outside `--freestanding --target=x86_64-unknown-none-elf --boot-format=pvh|multiboot2`, `E0609` on alignment/straddle/overlap/limit violations) with linker-computed multi-level PDPT/PD/PT `PCD|PWT|NX` mappings (sharing RAM PD0 for GiB 0 and sharing PTs within a 2 MiB slot), guard-paged zero-init `RW|NX` DMA region, exact `native::admit` boot `main` signature & `param.refinement.is_none()` enforcement, and preserved `12,288 B` default PVH image + `EFER.NXE`.
  - Added exhaustive `mmio_{read,write}_{u8,u16}` (raising width mask ceiling to `15`, keeping perm mask `<= 3`) and freestanding `x86_64` `pio_{in,out}_{u8,u16,u32}` intrinsics (`cap Unsafe`, `@host` sinks rejecting `@enclave` with `E0401`, `E0604` on non-freestanding/non-`x86_64` including direct LLVM emitter callers).
  - Added `pub linear struct Virtq[const Q]` in `core.virtq` (`Q` power-of-two `1..=256`, `dma_phys` bound & 16-byte aligned at `virtq_init`, payload confinement disjoint from ring tables, private RAM bookkeeping, strict release/acquire `dma_fence()` ordering), plus [examples/freestanding_virtio/main.sx](examples/freestanding_virtio/main.sx) and QEMU-verified PVH tests (`m102_pvh_mmio_virtio`).
- **Pure-Silex `core.tee` Evidence Parsers, Sealed `std.tee` SEV-SNP P-384 Verifier & Arena Private-Field Soundness Fix (M103):**
  - Added freestanding-safe `core.tee` returning strictly `Unverified*` structs: `parse_sev_snp_report` (1,184 B v2/v3, `vmpl == 0`, `sig_algo == 1`, policy bits 18/19 == 0, 24-byte zero `sig_r`/`sig_s` padding checks, `reported_tcb` at `0x180`), `parse_tdx_tdreport` (1,024 B Intel TDX 1.5 offsets, 17 zero-checked reserved bytes `[495..512]`, `mrsignerseam`/`seam_attributes`/`rtmr0..3`, debug bit 0 == 0), and parse-only `parse_tdx_quote_v4` (48 B header, 584 B `TD10` body, exact `quote_sig_data_len` + mandatory `qe_cert_data_type == 6` nested QE report & inner cert validation).
  - Added `std.tee` exporting sealed `VerifiedSevSnpIdentity` (zero `pub` fields, private `Seal` enum, non-`#[repr(C)]`, read-only accessors) and `verify_sev_snp_report_with_vcek` (canonical minimal DER encoding of LE `(r, s)` verified with `std.crypto.ecdsa::ecdsa_p384_verify_der` over `raw[0..672]` + `ct_eq_bytes` on `report_data`/`measurement`, verified with four OpenSSL-checked P-384 vectors including 104-byte both-high-bit and leading-zero `s` cases).
  - Hardened `silex-typeck` `zero_valid` (`E0225`) so `arena_alloc_slice[T]` rejects foreign structs with private fields or private struct type names across direct, nested, array, and generic instances (`m103_tee_attest`).
- **Release Gate, CI & Documentation Parity (M104):** Bumped workspace and CLI version to `2.8.0`, registered `m100`–`m103` across `.github/workflows/{ci,release}.yml` (Linux + macOS), preserved `#![forbid(unsafe_code)]` across all 10 compiler crates and zero external `Cargo.lock` drift (`44` external / `54` total crates), updated all public docs and `skills/silex/SKILL.md` with honest claim ceilings, and cleared cross-family `Claude Opus 5.6 --effort high` pre-teardown soundness audits (`0C / 0H`).

## [2.7.0] - 2026-12-27

### Multi-Core Confidential Inference (`MmapRo` + `par_for_chunks`), `x86_64`/Linux `aarch64` SIMD Parity & Frontier Verification (M95–M99)
- **Capability-Gated Read-Only Snapshot Mapping (`MmapRo`) & Linux Seccomp `PROT_EXEC` Hardening (M95):**
  - Added strictly linear `MmapRo[Root(p)]` (`16 B` `{ ptr, len }` on 64-bit `@host`; `E0604` on 32-bit/WASM/freestanding/GPU; `E0601` at C boundaries) reusing existing `cap Fs[ReadOnly, Root(p)]` policy aliases, with `fs_mmap_ro(sink FileHandle[ReadOnly, Root(p)], copy max_bytes)`, `mmap_as_slice(let MmapRo[Root(p)]) -> Slice[u8]@host`, and linear `mmap_close(sink MmapRo[Root(p)])`.
  - Implemented `__silex_fs_mmap_ro` / `__silex_fs_mmap_close` in `silex_rt_fs.c` as an **immutable-after-load private anonymous snapshot** (`mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS)` → `0x7ffff000`-capped chunked `pread` supporting `>= 2 GiB` snapshots on macOS Darwin → `EINTR`-retried trailing 1-byte growth probe → `mprotect(PROT_READ)` → unconditional `close(fd)`, rejecting `fd < 3` without closing 0–2, `4 GiB` ceiling, `_exit(126)` on unexpected `munmap` failure), preserving `silex-refine` slice immutability with zero `SIGBUS`.
  - Added ancestor-preserving MVS borrow-loan tracking for `mmap_as_slice` in `silex-typeck/src/soundness/mvs.rs` (`E0204`/`E0203`/`E0207`), scoped `fs_import` allowlist entries (`mmap`, `munmap`, `mprotect`, `_exit`), and replaced unconditional `mmap`/`mprotect` entries in `silex_rt_sandbox.c` with Linux seccomp-bpf rules denying any `prot & PROT_EXEC != 0` call via `EPERM` on `x86_64` and `aarch64` (`m95_mmap_ro`).
- **Zero-Copy Scoped Multi-Core Parallelism (`par_for_chunks`, M96):**
  - Added `par_for_chunks(t: cap Thread, num_threads, chunk_len, worker_fn, inout out_slice, extra_args...) -> Result[(), i32]` across both Cranelift (`--dev`) and LLVM/MLIR (`--release`) backends with typed trampolines, sharing immutable `let Slice[T]@host` (including `MmapRo` views) and partitioning `inout MutSlice[U]@host` into provably disjoint sub-slices with zero heap `Arc`.
  - Enforced `thread_spawn`'s full worker predicate (rejecting polymorphic/kernel/`export "C"` workers, any `requires`/return/parameter `where` refinements, zero-sized `U`, capabilities including `cap Thread`, OS handles, atomics, scoped structs, linear types, and non-`@host` spaces), DMA taint propagation through `chunk_len` (`E0401`), `--gpu=sim` thread rejection (`E0604`), and hard `E0606_STACK_BUDGET_EXCEEDED` budgets (`<= 1.5 MiB` worker / `thread_spawn` caller, `<= 6 MiB` hosted `main`).
  - Implemented `__silex_par_for_chunks` in `silex_rt_thread.c` with a dedicated 64-worker pool (leaving `thread_spawn`'s 64-slot table untouched), unified bounded-CAS claim loop (overflow-free near `SIZE_MAX`, deterministic completion on partial `pthread_create` failure), caller/worker `pthread_setcancelstate(PTHREAD_CANCEL_DISABLE)`, and `_exit(126)` on `pthread_join` failure (`m96_par_for_chunks`).
- **`x86_64` Quantized SIMD Parity (`SSE2` + `x86-64-v3`) & Linux `aarch64` `+dotprod` (M97):**
  - Added always-on baseline `x86_64` SSE2 `pmaddwd` lowering for `simd_dot_acc_i8x16` (15 instructions, PVH-safe) and closed `CpuProfile` (`--cpu-profile=baseline|x86-64-v3|armv8-dotprod` and `[build] cpu_profile` in `silex.toml`, included in all check/object cache keys, `E0604` on invalid target/`--dev`/`--freestanding`/`--boot-format=pvh`, rejected in vendored manifests).
  - Lowered `x86-64-v3` via pairwise `@llvm.x86.avx2.pmadd.wd` and `armv8-dotprod` via `-march=armv8-a+dotprod` (`sdot.4s`, zero unguarded LSE) with strictly baseline startup guards (`silex_rt_cpu.c`: full x86-64-v2+v3 CPUID + `XGETBV(0)` and Linux `getauxval(AT_HWCAP) & HWCAP_ASIMDDP`) executed before `__silex_sandbox_init`, scoped guard imports, undefined `llvm.*` symbol rejection in `native_verify`, and per-profile `__silex_ct_*` constant-time disassembly checks (`m97_simd_isa_parity`).
- **Zero-Dep Compiler Fuzzer (*Rattle*), `W0701_VACUOUS_REQUIRES` (*Bend 2*) & `SILEX_SIM_SEED` (*Antithesis*) (M98):**
  - Hardened post-parser `typeck`, `refine`, and `ir` passes with consistent 128-level depth limits on 32 MiB scoped threads (`E0113`) and checked arithmetic.
  - Added `W0701_VACUOUS_REQUIRES` (`Severity::Warning` in `--diag=json`) emitted only on proved contradiction via an isolated `vacuity_steps` solver counter (non-generic or all-instance contradictory, span-deduplicated).
  - Added `crates/silexc/tests/m98_fuzz_refine_sim.rs`: child-process-isolated Lane A crash fuzzer (400 cases with stage coverage counters) + Lane B dual-backend differential oracle (25 generated programs across Cranelift vs. LLVM), mutation-to-fail contract oracles on `verified_slice_parser.sx`/`q8_matmul.sx`/`bf16_matmul.sx`, and 32-seed `SILEX_SIM_SEED` deterministic simulation across `std.tls` (including exact `notBefore`/`notAfter` and mTLS clock pinning), `std.http`, and `std.crypto.x509`.
- **Release Gate, Multi-Core Benchmark & Documentation Parity (M99):** Bumped workspace and CLI version to `2.7.0`, added [benchmarks/par_q4_matmul/par_q4_matmul.sx](benchmarks/par_q4_matmul/par_q4_matmul.sx) + [benchmarks/run_par_q4_matmul.py](benchmarks/run_par_q4_matmul.py) hitting **`709.93 GOPS`** @ 8T (**6.41×** scaling, **3.38×** Clang `-O3 -pthread`, **3.80×** Rust `-O3`, `70,168 B` sandboxed binary, bit-exact parity), registered `m95`–`m98` across `.github/workflows/{ci,release}.yml`, updated all public docs and `skills/silex/SKILL.md`, preserved `#![forbid(unsafe_code)]` across all 10 compiler crates with zero external `Cargo.lock` drift (`44` external / `54` total crates), and cleared cross-family `Claude Opus 5.6` pre-teardown soundness audits (`0C / 0H`).

## [2.6.0] - 2026-12-27

### Portable `bf16` C-ABI, Vectorized `SIMD_BF16X8_TO_F32X8`, Nested Workspace `fmt` (`F-026`), Authenticated CRL Metadata & Constant-Time/Anti-Dump Gates (M90–M94)
- **Portable `bf16` Storage C-ABI, Register-Only `SIMD_BF16X8_TO_F32X8`, 4-Column `bf16_matmul` & MLIR Error Propagation (M90):**
  - Enabled portable `uint16_t*` C-ABI support in `silex-typeck/src/soundness/caps_abi.rs` and `silex-codegen-cranelift/src/header.rs` for `Slice[bf16]` / `MutSlice[bf16]` (`Host` / `DmaShared`), `inout bf16` (`Host`), and `#[repr(C)]` structs containing `bf16` or `[bf16; N]` fields (enforcing `E0602_REPR_C_PADDING`), while strictly rejecting by-value `let`/`copy`/`-> bf16`, all `@enclave` `bf16` C parameters/structs, and `f16`/`f32`/`f64`/`v8bf16` with `E0601_ABI_FORBIDDEN_TYPE`.
  - Replaced the 8-lane scalar widen loop for `SimdBf16x8ToF32x8` with register-only `IrInst::SIMD_BF16X8_TO_F32X8` (`V8Bf16 -> V8F32`), enforcing operand/result type and memory-space equality (`a.space == out.space`) in `silex-ir/src/verify.rs`, typed 17-ID scalarization in `silex-ir/src/ir.rs`, `align 2` `V8Bf16` loads/stores + `zext <8 x i16> -> shl 16 -> bitcast <8 x float>` in `llvm_ir.rs`, valid MLIR lowering in `mlir.rs`, and fail-closed `E0604_UNSUPPORTED_TARGET` rejection on SPIR-V with zero published output.
  - Upgraded [benchmarks/systems/bf16_matmul.sx](benchmarks/systems/bf16_matmul.sx) to `Slice[bf16]`/`MutSlice[bf16]` with zero-dimension & overflow guards and 4-column register blocking (`dot_bf16_4col` + `dot_bf16_1col`, zero inner-loop bounds traps), lifting `128×128×512` throughput **`9.96×`** over `v2.5.0` (`4.13` → **`41.15 GFLOPS`**, `2,040 B` stripped `.o`, **4.81×** Clang `-O3` and **7.82×** Rust `-O3`, bit-exact RNE parity across `1×1`/`1×4`/`1×5`, `±inf` narrowing overflow, and 2-byte aligned offsets) while sustaining **`216.48 GOPS`** `q8_matmul.sx` and **`105.57 GOPS`** `q4_matmul.sx`.
  - Exported `try_emit_mlir` / `try_emit_mlir_with_mode` and wired CLI `--emit=mlir` in `silexc/src/main.rs` to report structured `E0604_UNSUPPORTED_TARGET` (WASM) / `E0603_CODEGEN_ERROR` (other targets) without creating or overwriting destination `.mlir` files.
- **Explicit Nested Virtual Workspace `fmt` (`F-026`) & Unified macOS System Alias Hardening (M91):**
  - Permitted `silexc fmt [--check] [-p <member>] <nested>/silex.toml` when an explicit nested virtual workspace manifest lies strictly outside `vendor/`, outside packages, and canonically disjoint (two-way via `admission::confined`) from every validated outer workspace member across all ancestors, closing `F-026` while preserving per-member preflight budgets and keeping directory operands, `vendor/` hiding, case-folded/relative member overlaps, and 3-level nesting rejected fail-closed (`E0513`).
  - Unified root-owned macOS `/tmp`, `/var`, and `/etc` → `/private/...` system-alias validation (`admission::macos_system_alias`) identically across ancestor and leaf positions in `admission::confined` and `format.rs` (keeping bare `/tmp` rejected as a `fmt` root).
- **Authenticated CRL Metadata & Startup Issuer Validator (`std.crypto.x509`, M92):**
  - Added `X509_MAX_CRL_NUMBER_BYTES = 20`, `X509CrlMetadata` (`this_update_utc`, `next_update_utc`, `entry_count`, `has_crl_number`, right-aligned big-endian `crl_number: [u8; 20]`, `crl_number_len`), `X509CrlCheck`, `x509_verify_crl_issuer` (validating v3 CA `BasicConstraints.cA` + explicit `KeyUsage` `keyCertSign` & `cRLSign` + CRL signature without requiring a leaf certificate), `x509_verify_crl_with_meta`, and `x509_crl_number_cmp`.
  - Enforced RFC 5280 §5.2.3 `cRLNumber` (`2.5.29.20`) canonicalization strictly on CRL-level extensions (`!entry` gate, stripping required DER sign-padding zero before the 20-byte unsigned magnitude cap, accepting `0` through `2^160 - 1`, rejecting negative/empty/non-minimal/trailing/21-byte-magnitude/critical/duplicate encodings across all three CRL functions) with `0 B` `TlsWireBuf` growth (`108,416 B`).
- **Sandboxed-Program Anti-Dump Hardening, `__silex_ct_*` Branch-Freedom Gate & `silex-refine` Differential Harness (M93):**
  - Added unconditional `#include <sys/resource.h>` and startup anti-dump hardening in `silex_rt_sandbox.c` (`setrlimit(RLIMIT_CORE, {0, 0})` on Linux/macOS + `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` on Linux inside `__silex_sandbox_init` before `confine(p)`, zero seccomp/Seatbelt allowlist widening) and permitted `"setrlimit"` in `native_verify::sandbox_import`.
  - Added `crates/silexc/tests/m93_ct_antidump_refine.rs` enforcing non-vacuous machine-code disassembly branch-freedom verification on `__silex_ct_eq_u64`, `__silex_ct_select_u64`, and `__silex_ct_eq_bytes` (host + bare `x86_64`), pre-confinement anti-dump checks, and scaled-loop bounds-elision differential equivalence verifying `label %trap,` retention vs. elision.
- **Release Gate & Documentation Parity (M94):** Bumped workspace and CLI version to `2.6.0`, registered `m90`–`m93` and macOS `--bin silexc` unit tests in `.github/workflows/{ci,release}.yml`, updated `SECURITY.md`, `docs/SECURITY_ARCHITECTURE.md`, `docs/LANGUAGE_GUIDE.md` (with `m51`-verified `v2.1`–`v2.6` tours), `docs/ROADMAP.md` (`v2.6.0`–`v2.8.0`), `docs/SPEC.md`, `docs/CLI_AND_DIAGNOSTICS.md`, `docs/BENCHMARKS.md`, and `skills/silex/SKILL.md`, preserved `#![forbid(unsafe_code)]` across all 10 compiler crates with zero external `Cargo.lock` drift (`44` external / `54` total crates), and cleared cross-family `Claude Opus 5.6` pre-teardown audits (`0C / 0H`).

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
