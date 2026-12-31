# Silex benchmarks

## Silex v2.22.0 release verification (M163)

The gate checks **66 named source mutants** on each backend. The ALPN lane has 15, OCSP and stapling have 24, and resumption has 27. Separate checks cover linear use, the immediate IR wipe and local OpenSSL 3.5 resumption in both directions for all three cipher suites. Set `SILEX_CACHE_DIR=""`. The default seed is `0x511e_7222`. Set `SILEX_SIM_SEED=1` for the alternate run.

### Hosted layouts

| Type | Size (B) | Alignment (B) |
|---|---:|---:|
| `TlsWireBuf` | 108,808 | 8 |
| `TlsResumptionTicket` | 1,216 | 8 |
| `TlsSecrets` | 280 | 8 |
| `TlsSignKeyKind` | 1 | 1 |
| `X509ChainVerifier` | 360 | 8 |

The wire buffer grew by 392 B and stays 248 B below its 109,056 B limit. With one local wire buffer and the largest measured TLS root, allow 108,808 + 60,416 = 169,224 B before other storage. Use a hosted thread stack of at least 256 KiB (≥ 512 KiB recommended), and count secrets, tickets, other locals and application frames separately.

### Stack boundaries in bytes

Hosted `--dev` and `--release` use the same IR accounting. The total includes the test caller. Each total passes and one byte less gives `E0606`. Bare totals include the ELF stack check for `x86_64-unknown-none-elf --release`. A dash marks a hosted-only probe. These limits describe the compiled test programs. They do not measure native hosted thread exhaustion.

#### 23 new exports

| Root | Host IR | Host total | Bare IR | Bare total |
|---|---:|---:|---:|---:|
| `x509_verify_ocsp_with_meta` | 38,656 | 39,008 | 38,656 | 43,680 |
| `x509_verify_ocsp` | 39,472 | 39,824 | 39,472 | 44,544 |
| `x509_verified_chain_depth` | 208 | 304 | 208 | 1,344 |
| `x509_verified_pin_index` | 96 | 192 | 96 | 1,344 |
| `tls_set_alpn` | 1,776 | 2,016 | — | — |
| `tls_alpn_protocol` | 768 | 944 | — | — |
| `tls_client_request_ocsp_staple` | 480 | 640 | — | — |
| `tls_server_step_with_ocsp` | 60,352 | 61,024 | — | — |
| `tls_server_step_mtls_with_ocsp` | 60,400 | 61,264 | — | — |
| `tls_server_ocsp_verified` | 208 | 320 | — | — |
| `tls_ticket_empty` | 112 | 192 | — | — |
| `tls_ticket_wipe` | 496 | 592 | — | — |
| `tls_ticket_drop` | 3,520 | 3,872 | — | — |
| `tls_ticket_valid` | 96 | 208 | — | — |
| `tls_read_with_ticket` | 42,608 | 42,864 | — | — |
| `tls_client_init_resumed_strict` | 42,768 | 43,472 | — | — |
| `tls_client_init_resumed_spiffe_strict` | 42,832 | 43,600 | — | — |
| `tls_server_issue_ticket` | 40,704 | 41,264 | — | — |
| `tls_server_step_resumable` | 60,384 | 61,184 | — | — |
| `tls_server_step_mtls_resumable` | 60,416 | 61,344 | — | — |
| `tls_is_resumed` | 208 | 320 | — | — |
| `tls_resumed_peer_leaf_sha256` | 624 | 752 | — | — |
| `tls_resumed_peer_anchor_index` | 304 | 400 | — | — |

The largest new TLS probe uses 61,344 B. That leaves 4,192 B below 65,536 B. This ceiling applies to probes that borrow wire storage.

#### 47 carried checks

The first 18 entries use the M159 probes. The next five borrow TLS state. The final TLS program owns its buffer and secrets. Its `main` uses 170,672 B, up from 169,936 B. This separate program includes caller storage and has a 1,572,864 B ceiling.

| Root | Host IR | Host total | Bare IR | Bare total |
|---|---:|---:|---:|---:|
| `ecdsa_p384_public_key` | 9,296 | 9,792 | 9,296 | 13,208 |
| `ecdsa_p384_sign_rfc6979` | 11,040 | 11,648 | 11,040 | 16,152 |
| `encode_sealed_blob_header_v1` | 960 | 1,376 | 960 | 1,376 |
| `hkdf_expand_label_sha256_enclave` | 7,040 | 7,728 | 7,040 | 8,176 |
| `hkdf_expand_label_sha384_enclave` | 7,328 | 8,016 | 7,328 | 8,576 |
| `parse_sealed_blob_header_v1` | 1,696 | 2,320 | 1,696 | 2,320 |
| `tee_open_enclave_blob_v1` | 8,992 | 9,744 | 8,992 | 10,176 |
| `tee_seal_enclave_blob_v1` | 9,312 | 10,160 | 9,312 | 10,296 |
| `tls_client_init_mtls_spiffe_strict` | 42,720 | 43,376 | — | — |
| `tls_client_init_spiffe_strict` | 42,720 | 43,088 | — | — |
| `tls_client_step_mtls` | 60,368 | 61,088 | — | — |
| `tls_client_step_mtls_spiffe` | 60,368 | 61,120 | — | — |
| `tls_client_step_spiffe` | 60,336 | 60,688 | — | — |
| `tls_server_step_mtls` | 60,384 | 61,056 | — | — |
| `tls_server_step_with_key` | 60,336 | 60,928 | — | — |
| `x509_valid_trust_domain` | 448 | 592 | 448 | 656 |
| `x509_verify_chain_server_spiffe` | 41,152 | 41,520 | 41,152 | 46,616 |
| `x509_verify_step_server_spiffe` | 39,648 | 40,032 | 39,648 | 44,072 |
| `tls_client_init_pinned_strict` | 42,656 | 43,040 | — | — |
| `tls_client_init_mtls_strict` | 42,656 | 43,328 | — | — |
| `tls_server_peer_spiffe_id` | 32,944 | 33,232 | — | — |
| `tls_server_peer_leaf_der` | 736 | 912 | — | — |
| `tls_server_peer_leaf_sha256` | 3,584 | 3,712 | — | — |
| `main → tls_client_step_mtls` | 170,672 | 170,672 | — | — |

The other 23 programs measure the complete entry chain from `main`. Their host IR equals the host total. The largest is `verify_tdx_quote_v5_with_pcs` at 94,064 B hosted and 94,048 B bare.

| Root | Host IR | Host total | Bare IR | Bare total |
|---|---:|---:|---:|---:|
| `verify_sev_snp_report_with_vlek_chain` | 44,016 | 44,016 | 44,000 | 44,000 |
| `verify_blackwell_gpu_evidence_v1` | 55,568 | 55,568 | 55,552 | 55,552 |
| `verify_tdx_quote_v5_with_pcs` | 94,064 | 94,064 | 94,048 | 94,048 |
| `verify_tdx_quote_v5_with_pcs_ex` | 87,648 | 87,648 | 87,632 | 87,632 |
| `snp_channel_seal_key_request` | 11,184 | 11,184 | 11,168 | 11,800 |
| `snp_channel_open_key_response` | 11,520 | 11,520 | 11,504 | 12,424 |
| `snp_channel_seal_report_request_ex` | 11,216 | 11,216 | 11,200 | 11,928 |
| `snp_channel_open_report_response` | 13,696 | 13,696 | 13,680 | 15,496 |
| `aes256_gcm_open_enclave` | 5,648 | 5,648 | 5,632 | 5,848 |
| `aes256_gcm_seal_enclave` | 5,616 | 5,616 | 5,600 | 5,816 |
| `chacha20_poly1305_open_enclave` | 5,440 | 5,440 | 5,424 | 5,736 |
| `chacha20_poly1305_seal_enclave` | 5,408 | 5,408 | 5,392 | 5,688 |
| `sha256_enclave` | 3,984 | 3,984 | 3,968 | 4,360 |
| `sha384_enclave` | 4,368 | 4,368 | 4,352 | 4,808 |
| `sha512_enclave` | 4,464 | 4,464 | 4,448 | 4,920 |
| `hmac_sha256_enclave` | 5,552 | 5,552 | 5,536 | 5,904 |
| `hkdf_expand_sha256_enclave` | 6,544 | 6,544 | 6,528 | 7,168 |
| `hmac_sha384_enclave` | 5,840 | 5,840 | 5,824 | 6,240 |
| `hkdf_expand_sha384_enclave` | 6,896 | 6,896 | 6,880 | 7,632 |
| `aes128_gcm_open_enclave` | 5,616 | 5,616 | 5,600 | 5,816 |
| `aes128_gcm_seal_enclave` | 5,584 | 5,584 | 5,568 | 5,784 |
| `verify_sev_snp_report_with_cert_table` | 47,440 | 47,440 | 47,424 | 56,280 |
| `verify_sev_snp_report_with_vlek_cert_table` | 46,720 | 46,720 | 46,688 | 46,688 |

The separate exported GPU verifier remains at 57,728 B. The two extra certificate-table object probes use 56,376 B for VCEK and 55,768 B for VLEK. The bare P-384 signer still has only 232 B of margin below 16 KiB. Check the complete application chain and allow for interrupts.

### Pinned boot images for v2.22.0

| Image or binary | Size | Change from `v2.21.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| Private SEV-SNP IGVM, 2 vCPUs | **69,632 B** | Byte-identical | `a799c0aa7d486d3fab0c43831f3dc0b21a7c08c28c38019e4aedc73d491747ae` |
| Private SEV-SNP IGVM, 64 vCPUs | **331,776 B** | Byte-identical | `7397ee498ec6caa944b707632bb240e0e6856e6259dc6cff52fc9eddf797d4f8` |
| Private Intel TDX IGVM, 2 vCPUs | **65,536 B** | Byte-identical | `1ca5e3d2f2bd5421a9369ff8db62c30c53a8246f7381f521165d0d4271dbcf59` |
| Private Intel TDX IGVM, 64 vCPUs | **73,728 B** | Byte-identical | `93371facded01579791cf948e01709b2cb89c4545c8429f12dbdf493ecc7d8ca` |
| SEV-SNP shared MMIO window | — | Byte-identical | `b0568b1b6e1cfd859f2b0079505ffef94e126500d4a3cab0c11f7f8993d44068` |
| SEV-SNP shared MMIO and 8 KiB DMA windows | — | Byte-identical | `bfc3d326acd316253e954015d2d58bfe2d0c2e74c7e661afb670cad6c6e86f14` |

Only these nine fixtures were compared. These checks give no machine-code timing proof or evidence of execution on physical AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware.

## Silex v2.21.0 Zero-Regression Verification (`silexc 2.21.0`)

M159 checks 53 named mutants on each backend (28 in lane 1, 16 in lane 2 and 9 in lane 3). It runs the 29 earlier stack checks and the following 18 roots. All numbers are bytes. Hosted `--dev` and `--release` use the same IR accounting. The host limit includes the small test caller. Bare builds use `x86_64-unknown-none-elf --release`. They check both the IR estimate and the call chain with ELF `.stack_sizes` records. For each applicable build the exact limit passes and one byte less gives `E0606`.

| Root | Dev IR | Release IR | Host limit | Bare IR | ELF verified chain | Bare limit |
|---|---:|---:|---:|---:|---:|---:|
| `hkdf_expand_label_sha256_enclave` | 7,040 | 7,040 | 7,728 | 7,040 | 7,488 | 8,176 |
| `hkdf_expand_label_sha384_enclave` | 7,328 | 7,328 | 8,016 | 7,328 | 7,888 | 8,576 |
| `encode_sealed_blob_header_v1` | 960 | 960 | 1,376 | 960 | 960 | 1,376 |
| `parse_sealed_blob_header_v1` | 1,696 | 1,696 | 2,320 | 1,696 | 1,696 | 2,320 |
| `tee_seal_enclave_blob_v1` | 9,312 | 9,312 | 10,160 | 9,312 | 9,448 | 10,296 |
| `tee_open_enclave_blob_v1` | 8,992 | 8,992 | 9,744 | 8,992 | 9,424 | 10,176 |
| `x509_valid_trust_domain` | 448 | 448 | 592 | 448 | 656 | 656 |
| `x509_verify_chain_server_spiffe` | 41,392 | 41,392 | 41,760 | 41,392 | 47,112 | 47,112 |
| `x509_verify_step_server_spiffe` | 39,888 | 39,888 | 40,272 | 39,888 | 44,072 | 44,072 |
| `tls_client_init_spiffe_strict` | 42,496 | 42,496 | 42,864 | — | — | — |
| `tls_client_init_mtls_spiffe_strict` | 42,496 | 42,496 | 43,152 | — | — | — |
| `tls_client_step_spiffe` | 60,000 | 60,000 | 60,352 | — | — | — |
| `tls_client_step_mtls_spiffe` | 60,032 | 60,032 | 60,784 | — | — | — |
| `ecdsa_p384_public_key` | 9,296 | 9,296 | 9,792 | 9,296 | 13,208 | 13,208 |
| `ecdsa_p384_sign_rfc6979` | 11,040 | 11,040 | 11,648 | 11,040 | 16,152 | 16,152 |
| `tls_client_step_mtls` | 60,032 | 60,032 | 60,752 | — | — | — |
| `tls_server_step_with_key` | 59,664 | 59,664 | 60,256 | — | — | — |
| `tls_server_step_mtls` | 59,728 | 59,728 | 60,400 | — | — | — |

For M156 the verified chain excludes the export wrapper. The bare limit includes that wrapper and any wipe reserve. For X.509 and P-384 the verified chain includes the exported probe because the optimizer can inline the root. A dash means hosted TLS only. **The P-384 signer uses 16,152 B with the probe. That leaves only 232 B below 16 KiB for additional bare-metal callers.** Check the complete application chain and allow for interrupts.

The IR calibration uses a 2,240 B callee and a 2,320 B caller on all three profiles. The 4,560 B limit passes and 4,559 B fails. A separate native probe on the test toolchain has frames of 2,344 B and 2,424 B. The ELF sum is 4,768 B even though the IR estimate is 400 B. The GPU entry `silex_cc_verify_gpu_evidence` passes at 57,728 B and fails at 57,727 B.

| Hosted type | Size (B) | Alignment (B) |
|---|---:|---:|
| `TlsWireBuf` | 108,416 | 8 |
| `X509ChainVerifier` | 360 | 8 |
| `TlsSignKeyKind` | 1 | 1 |

In v2.21.0, the hosted compiler IR estimate for `tls_server_peer_leaf_der` increased from 480 B to **736 B** because the function now clears the output on every entry. The estimate from `main` for `tls_client_step_mtls` increased from 169,664 B to **169,936 B**. This includes caller storage.

### Minimum Supported Hosted Thread Stack

The compiler estimates that a caller with one local wire buffer needs 108,416 + 60,032 = 168,448 B before other storage. The poll borrows the buffer. Count the buffer once. The following sizes are provisioning guidance. The gate does not independently measure hosted native frames or test OS thread exhaustion. For freestanding P-384 on bare metal, it measures native frames from ELF `.stack_sizes` records.

| Use | Caller-owned wire | Largest poll (compiler IR call-chain estimate) | Space left for other frames and storage | Thread stack |
|---|---:|---:|---:|---:|
| One connection, minimum | 108,416 B | 60,032 B | 93,696 B | ≥ 256 KiB |
| One connection, recommended | 108,416 B | 60,032 B | 355,840 B | ≥ 512 KiB |
| Multiple connections or `silex-infer` | 108,416 B per local wire | 60,032 B per active chain | Check secrets, buffers and application frames separately | ≥ 6 MiB recommended |

### Pinned boot images

| Image or binary | Size | Change from `v2.20.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| Private SEV-SNP IGVM, 2 vCPUs | **69,632 B** | Byte-identical | `a799c0aa7d486d3fab0c43831f3dc0b21a7c08c28c38019e4aedc73d491747ae` |
| Private SEV-SNP IGVM, 64 vCPUs | **331,776 B** | Byte-identical | `7397ee498ec6caa944b707632bb240e0e6856e6259dc6cff52fc9eddf797d4f8` |
| Private Intel TDX IGVM, 2 vCPUs | **65,536 B** | Byte-identical | `1ca5e3d2f2bd5421a9369ff8db62c30c53a8246f7381f521165d0d4271dbcf59` |
| Private Intel TDX IGVM, 64 vCPUs | **73,728 B** | Byte-identical | `93371facded01579791cf948e01709b2cb89c4545c8429f12dbdf493ecc7d8ca` |
| SEV-SNP shared MMIO window | — | Byte-identical | `b0568b1b6e1cfd859f2b0079505ffef94e126500d4a3cab0c11f7f8993d44068` |
| SEV-SNP shared MMIO and 8 KiB DMA windows | — | Byte-identical | `bfc3d326acd316253e954015d2d58bfe2d0c2e74c7e661afb670cad6c6e86f14` |

The comparison covers only these fixtures. It does not measure throughput or show execution on physical AMD SEV-SNP, Intel TDX or NVIDIA GPU hardware.

## Silex v2.20.0 Zero-Regression Verification (`silexc 2.20.0`)

Verified on Apple Silicon with `silexc 2.20.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.19.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| Private SEV-SNP IGVM, 2 vCPUs | **69,632 B** | Byte-identical | `a799c0aa7d486d3fab0c43831f3dc0b21a7c08c28c38019e4aedc73d491747ae` |
| Private SEV-SNP IGVM, 64 vCPUs | **331,776 B** | Byte-identical | `7397ee498ec6caa944b707632bb240e0e6856e6259dc6cff52fc9eddf797d4f8` |
| Private Intel TDX IGVM, 2 vCPUs | **65,536 B** | Byte-identical | `1ca5e3d2f2bd5421a9369ff8db62c30c53a8246f7381f521165d0d4271dbcf59` |
| Private Intel TDX IGVM, 64 vCPUs | **73,728 B** | Byte-identical | `93371facded01579791cf948e01709b2cb89c4545c8429f12dbdf493ecc7d8ca` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,392 B** | Same size | Not pinned |

The byte-identity result covers the pinned images in this table and the pinned shared-window images. Images that use `tee_smp_run`, `tee_snp_mmio_*` or one of the attestation intrinsics have no pinned digest, so this release makes no byte-identity claim for them.

| Stack of one call from `main` | `--dev` and `--release` | Freestanding, estimate | Freestanding, exact limit | Maximum |
|---|---:|---:|---:|---:|
| `sha256_enclave` | **3,984 B** | **3,968 B** | **4,360 B** | 8,192 B |
| `sha384_enclave` | **4,368 B** | **4,352 B** | **4,808 B** | 8,192 B |
| `sha512_enclave` | **4,464 B** | **4,448 B** | **4,920 B** | 8,192 B |
| `hmac_sha256_enclave` | **5,552 B** | **5,536 B** | **5,904 B** | 8,192 B |
| `hmac_sha384_enclave` | **5,840 B** | **5,824 B** | **6,240 B** | 8,192 B |
| `hkdf_expand_sha256_enclave` | **6,544 B** | **6,528 B** | **7,168 B** | 8,192 B |
| `hkdf_expand_sha384_enclave` | **6,896 B** | **6,880 B** | **7,632 B** | 8,192 B |
| `aes128_gcm_open_enclave` | **5,616 B** | **5,600 B** | **5,816 B** | 8,192 B |
| `aes128_gcm_seal_enclave` | **5,584 B** | **5,568 B** | **5,784 B** | 8,192 B |
| `verify_sev_snp_report_with_cert_table` | **47,440 B** | **47,424 B** | **56,376 B** | 48,128 B, exact limit 65,536 B |
| `verify_sev_snp_report_with_vlek_cert_table` | **46,720 B** | **46,688 B** | **55,768 B** | 48,128 B, exact limit 65,536 B |

| Stack of a TLS function (`--dev` and `--release`) | Measured | Maximum |
|---|---:|---:|
| `tls_client_init_pinned_strict` | **42,384 B** | 65,536 B |
| `tls_client_init_mtls_strict` | **42,384 B** | 65,536 B |
| `tls_server_peer_spiffe_id` | **32,944 B** | 65,536 B |
| `tls_server_peer_leaf_der` | **480 B** | 65,536 B |
| `tls_server_peer_leaf_sha256` | **3,584 B** | 65,536 B |
| `tls_client_step_mtls` | **169,664 B** | 1,572,864 B |

- **Two measures:** The estimate is the call chain from `main` that the compiler computes. For `x86_64-unknown-none-elf`, the build also adds up the ELF `.stack_sizes` records that Clang wrote, and rejects a program if either value is above the limit. The exact limit is the smallest `--max-stack-bytes` that the build accepts. The two certificate-table verifiers have a separate maximum of 65,536 B for it.
- The exact limits of these two verifiers come from an object that gets its arguments at run time. In a PVH image with constant arguments, Clang can remove code, and the limits are lower.
- **TLS functions** are for hosted targets only. The first five rows give the call chain of the function in an object without `main`. The last row gives the call chain from `main`.
- **Exact limits:** The gate checks that each build passes at its exact limit and fails with `E0606` at one byte less. On a host, the exact limit equals the estimate. The 12 ceilings of `v2.19.0` still hold.
- **Stack calibration:** In one build, the callee has a frame of 2,240 B and the caller has 2,320 B, so the call chain needs 2,240 + 2,320 = 4,560 B. The compiler accepts it at 4,560 B and rejects it at 4,559 B with `E0606` on all three targets.
- **`TlsWireBuf`** (108,416 B) and the `silex_cc_verify_gpu_evidence` stack (57,728 B) do not change.
- No throughput or physical TEE measurements were taken for this release.
- Replay the checks with `SILEX_CACHE_DIR="" SILEX_SIM_SEED=0x511e_7220 cargo test --offline --locked -p silexc --test m155_v220_fuzz_gate`. OpenSSL 3 must be first in `PATH`. The lockfile has 44 external packages and 54 packages in total.

## Silex v2.19.0 Zero-Regression Verification (`silexc 2.19.0`)

Verified on Apple Silicon with `silexc 2.19.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.18.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| Private SEV-SNP IGVM, 2 vCPUs | **69,632 B** | Byte-identical | `a799c0aa7d486d3fab0c43831f3dc0b21a7c08c28c38019e4aedc73d491747ae` |
| Private SEV-SNP IGVM, 64 vCPUs | **331,776 B** | Byte-identical | `7397ee498ec6caa944b707632bb240e0e6856e6259dc6cff52fc9eddf797d4f8` |
| Private Intel TDX IGVM, 2 vCPUs | **65,536 B** | Byte-identical | `1ca5e3d2f2bd5421a9369ff8db62c30c53a8246f7381f521165d0d4271dbcf59` |
| Private Intel TDX IGVM, 64 vCPUs | **73,728 B** | Byte-identical | `93371facded01579791cf948e01709b2cb89c4545c8429f12dbdf493ecc7d8ca` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,392 B** | Same size | Not pinned |

The byte-identity result covers the pinned images in this table and the pinned shared-window images. Images that use `tee_smp_run`, `tee_snp_mmio_*` or one of the attestation intrinsics have no pinned digest, so this release makes no byte-identity claim for them.

| Stack of one call from `main` | `--dev` and `--release` | Freestanding `--release` | Maximum |
|---|---:|---:|---:|
| `verify_sev_snp_report_with_vlek_chain` | **44,016 B** | **44,000 B** | 48,128 B |
| `verify_blackwell_gpu_evidence_v1` | **55,568 B** | **55,552 B** | 73,728 B |
| `verify_tdx_quote_v5_with_pcs` | **94,064 B** | **94,048 B** | 98,304 B |
| `verify_tdx_quote_v5_with_pcs_ex` | **87,648 B** | **87,632 B** | 98,304 B |
| `snp_channel_seal_key_request` | **11,184 B** | **11,168 B** | 16,384 B |
| `snp_channel_open_key_response` | **11,520 B** | **11,504 B** | 16,384 B |
| `snp_channel_seal_report_request_ex` | **11,216 B** | **11,200 B** | 16,384 B |
| `snp_channel_open_report_response` | **13,696 B** | **13,680 B** | 16,384 B |
| `aes256_gcm_open_enclave` | **5,648 B** | **5,632 B** | 8,192 B |
| `aes256_gcm_seal_enclave` | **5,616 B** | **5,600 B** | 8,192 B |
| `chacha20_poly1305_open_enclave` | **5,440 B** | **5,424 B** | 8,192 B |
| `chacha20_poly1305_seal_enclave` | **5,408 B** | **5,392 B** | 8,192 B |

- The freestanding column is the estimate for `x86_64-unknown-none-elf`. The build also adds up the frames that Clang made, and that sum must stay within the maximum too.
- **Stack calibration:** Two test functions with frames of 2,240 B each pass a limit of 4,000 B alone. Their call chain needs 4,560 B, so the compiler rejects it at 4,000 B and at 4,559 B and accepts it at 4,560 B. The result is the same on all three targets. Recursion and calls to external functions are rejected at every limit.
- **Compared with `v2.18.0`**, in the smaller test programs of that release, the VLEK verifier uses 192 B more stack and the three report channel functions use 16 B more. The v4 and v5 TDX verifiers do not change. The `v2.18.0` table shows the values of the two v5 functions in the wrong rows: the larger value belongs to `verify_tdx_quote_v5_with_pcs`, which calls the other function.
- **`TlsWireBuf`** (108,416 B), the `silex_cc_verify_gpu_evidence` stack (57,728 B) and the boot stubs with 64 vCPUs (569 B for SEV-SNP and 540 B for TDX) do not change.
- No throughput or physical TEE measurements were taken for this release.
- Replay the checks with `SILEX_CACHE_DIR="" SILEX_SIM_SEED=0x511e_7219 cargo test --offline --locked -p silexc --test m151_v219_fuzz_gate`. OpenSSL 3 must be first in `PATH`. The lockfile has 44 external packages and 54 packages in total.

## Silex v2.18.0 Zero-Regression Verification (`silexc 2.18.0`)

Verified on Apple Silicon with `silexc 2.18.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.17.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| Private SEV-SNP IGVM, 2 vCPUs | **69,632 B** | Byte-identical | `a799c0aa7d486d3fab0c43831f3dc0b21a7c08c28c38019e4aedc73d491747ae` |
| Private SEV-SNP IGVM, 64 vCPUs | **331,776 B** | Byte-identical | `7397ee498ec6caa944b707632bb240e0e6856e6259dc6cff52fc9eddf797d4f8` |
| Private Intel TDX IGVM, 2 vCPUs | **65,536 B** | Byte-identical | `1ca5e3d2f2bd5421a9369ff8db62c30c53a8246f7381f521165d0d4271dbcf59` |
| Private Intel TDX IGVM, 64 vCPUs | **73,728 B** | Byte-identical | `93371facded01579791cf948e01709b2cb89c4545c8429f12dbdf493ecc7d8ca` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,392 B** | Same size | Not pinned |

The byte-identity result covers the pinned images in this table and the pinned shared-window images. Images that use `tee_smp_run`, `tee_snp_mmio_*` or one of the attestation intrinsics have no pinned digest, so this release makes no byte-identity claim for them.

| Limit | Measured | Maximum |
|---|---:|---:|
| `verify_sev_snp_report_with_vlek_chain` stack (`--dev` and `--release`) | **43,792 B** | 48,128 B |
| `verify_tdx_quote_v5_with_pcs` stack (`--dev` and `--release`) | **87,616 B** | 98,304 B |
| `verify_tdx_quote_v5_with_pcs_ex` stack (`--dev` and `--release`) | **94,032 B** | 98,304 B |
| `verify_tdx_quote_v4_with_pcs` stack (`--dev` and `--release`) | **79,264 B** | 81,472 B |
| `snp_channel_seal_report_request` stack (`--dev` and `--release`) | **12,672 B** | 16,384 B |
| `snp_channel_seal_report_request_ex` stack (`--dev` and `--release`) | **12,400 B** | 16,384 B |
| `snp_channel_open_report_response` stack (`--dev` and `--release`) | **13,760 B** | 16,384 B |
| `silex_cc_verify_gpu_evidence` stack (`--dev` and `--release`) | **57,728 B** | 73,728 B |
| SEV-SNP boot stub, 64 vCPUs, `tee_snp_mmio_*`, `tee_snp_take_vmpck` and `tee_snp_extended_guest_request` | **569 B** | 1,024 B |
| Intel TDX boot stub, 64 vCPUs, `tee_tdx_get_report` and `tee_tdx_get_quote` | **540 B** | 1,024 B |
| SEV-SNP page tables, 64 vCPUs | **30** | 64 |
| SEV-SNP guest RAM, 64 vCPUs | **4,096,000 B** | Below the 16 MiB address limit |

- Stack rows give the call chain of a small `main` that makes one call. The SEV-SNP image uses eight MMIO windows in separate 512 GiB regions. Both images use a 2 MiB DMA window. The `v2.17.0` TDX row had no DMA window, so do not compare the two TDX stub sizes.
- Compared with `v2.17.0`, the v4 and v5 verifiers use 192 B more stack. `snp_channel_seal_report_request` uses 304 B more and `snp_channel_open_report_response` uses 48 B more.
- **`TlsWireBuf`:** Unchanged at **108,416 B**.
- No throughput or physical TEE measurements were taken for this release.
- Replay the checks with `SILEX_CACHE_DIR="" SILEX_SIM_SEED=0x511e_7218 cargo test --offline --locked -p silexc --test m147_v218_fuzz_gate`. OpenSSL 3 must be first in `PATH`. The lockfile has 44 external packages and 54 packages in total.

## Silex v2.17.0 Zero-Regression Verification (`silexc 2.17.0`)

Verified on Apple Silicon with `silexc 2.17.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.16.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| Private SEV-SNP IGVM, 2 vCPUs | **69,632 B** | Byte-identical | `a799c0aa7d486d3fab0c43831f3dc0b21a7c08c28c38019e4aedc73d491747ae` |
| Private SEV-SNP IGVM, 64 vCPUs | **331,776 B** | Byte-identical | `7397ee498ec6caa944b707632bb240e0e6856e6259dc6cff52fc9eddf797d4f8` |
| Private Intel TDX IGVM, 2 vCPUs | **65,536 B** | Byte-identical | `1ca5e3d2f2bd5421a9369ff8db62c30c53a8246f7381f521165d0d4271dbcf59` |
| Private Intel TDX IGVM, 64 vCPUs | **73,728 B** | Byte-identical | `93371facded01579791cf948e01709b2cb89c4545c8429f12dbdf493ecc7d8ca` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,392 B** | Same size | Not pinned |

The byte-identity result covers the pinned images in this table and the pinned shared-window images. Images that use `tee_smp_run` or `tee_snp_mmio_*` have no pinned digest, so this release makes no byte-identity claim for them.

| Limit | Measured | Maximum |
|---|---:|---:|
| `verify_tdx_quote_v5_with_pcs` stack (`--dev` and `--release`) | **87,424 B** | 98,304 B |
| `verify_tdx_quote_v5_with_pcs_ex` stack (`--dev` and `--release`) | **93,840 B** | 98,304 B |
| `verify_tdx_quote_v4_with_pcs` stack (`--dev` and `--release`) | **79,072 B** | 81,472 B |
| `snp_channel_seal_report_request` stack (`--dev` and `--release`) | **12,368 B** | 16,384 B |
| `snp_channel_open_report_response` stack (`--dev` and `--release`) | **13,712 B** | 16,384 B |
| `silex_cc_verify_gpu_evidence` stack (`--dev` and `--release`) | **57,728 B** | 73,728 B |
| `tee_smp_run` worker call chain with `tee_tdx_get_report` | Checked at 12,288 B and 12,289 B | 12,288 B |
| SEV-SNP boot stub, 64 vCPUs, `tee_snp_mmio_*` and `tee_snp_guest_request` | **569 B** | 1,024 B |
| Intel TDX boot stub, 64 vCPUs, `tee_tdx_get_report` | **266 B** | 1,024 B |
| SEV-SNP page tables, 64 vCPUs | **30** | 64 |
| SEV-SNP guest RAM, 64 vCPUs | **4,096,000 B** | Below the 16 MiB address limit |

- Stack rows give the call chain of a small `main` that makes one call. The SEV-SNP image uses eight MMIO windows in separate 512 GiB regions and a 2 MiB DMA window. The TDX image has no windows. Neither image uses `tee_smp_run`, so do not compare their stub sizes with the `v2.16.0` rows.
- Compared with `v2.16.0`, the v5 verifier uses 3,440 B more stack and the v4 verifier uses 272 B more.
- **`TlsWireBuf`:** Unchanged at **108,416 B**.
- No throughput or physical TEE measurements were taken for this release.
- Replay the checks with `SILEX_CACHE_DIR="" SILEX_SIM_SEED=0x511e_7217 cargo test --offline --locked -p silexc --test m143_v217_fuzz_gate`. OpenSSL 3 must be first in `PATH`. The lockfile has 44 external packages and 54 packages in total.

## Silex v2.16.0 Zero-Regression Verification (`silexc 2.16.0`)

Verified on Apple Silicon with `silexc 2.16.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.15.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| Private SEV-SNP IGVM, 2 vCPUs | **69,632 B** | Byte-identical | `a799c0aa7d486d3fab0c43831f3dc0b21a7c08c28c38019e4aedc73d491747ae` |
| Private SEV-SNP IGVM, 64 vCPUs | **331,776 B** | Byte-identical | `7397ee498ec6caa944b707632bb240e0e6856e6259dc6cff52fc9eddf797d4f8` |
| Private Intel TDX IGVM, 2 vCPUs | **65,536 B** | Byte-identical | `1ca5e3d2f2bd5421a9369ff8db62c30c53a8246f7381f521165d0d4271dbcf59` |
| Private Intel TDX IGVM, 64 vCPUs | **73,728 B** | Byte-identical | `93371facded01579791cf948e01709b2cb89c4545c8429f12dbdf493ecc7d8ca` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,392 B** | Same size | Not pinned |

The byte-identity result covers private IGVM images and shared-window images that use neither `tee_smp_run` nor `tee_snp_mmio_*`. The pinned SEV-SNP shared-window images are `b0568b1b…` and `bfc3d326…`. SEV-SNP images that call `tee_snp_mmio_*` intentionally change in `v2.16.0`, because M137 adds per-vCPU GHCB descriptors and `ghcb_init`.

| Limit | Measured | Maximum |
|---|---:|---:|
| `verify_tdx_quote_v5_with_pcs` stack (`--dev` and `--release`) | **83,984 B** | 98,304 B |
| `verify_tdx_quote_v4_with_pcs` stack (`--dev` and `--release`) | **78,800 B** | 81,472 B |
| `silex_cc_verify_gpu_evidence` stack (`--dev` and `--release`) | **57,728 B** | 73,728 B |
| `tee_smp_run` worker call chain | Checked at 12,288 B and 12,289 B | 12,288 B |
| SEV-SNP boot stub, 64 vCPUs, `tee_smp_run` and GHCB pages | **761 B** | 1,024 B |
| Intel TDX boot stub, 64 vCPUs, `tee_smp_run` | **751 B** | 1,024 B |
| Intel TDX boot stub, 64 vCPUs, no `tee_smp_run` | **540 B** | 1,024 B |
| SEV-SNP page tables, 64 vCPUs | **30** | 64 |
| SEV-SNP guest RAM, 64 vCPUs | **4,096,000 B** | Below the 16 MiB address limit |

- The 64-vCPU stub, page-table and RAM rows use eight MMIO windows in separate 512 GiB regions and a 2 MiB DMA window. The three SEV-SNP rows come from one image with 64 GHCB pages. The TDX rows come from two images.
- Compared with `v2.15.0`, the v5 verifier uses 480 B less stack and the v4 verifier uses 240 B more.
- **`TlsWireBuf`:** Unchanged at **108,416 B**.
- No throughput or physical TEE measurements were taken for this release.
- Replay the checks with `SILEX_CACHE_DIR="" SILEX_SIM_SEED=0x511e_7216 cargo test --offline --locked -p silexc --test m139_v216_fuzz_gate`. OpenSSL 3 must be first in `PATH` to sign the quote fixtures. The lockfile has 44 external packages and 54 packages in total.

## Silex v2.15.0 Zero-Regression Verification (`silexc 2.15.0`)

Verified on Apple Silicon with `silexc 2.15.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.14.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,392 B** | Same size | Not pinned |

SEV-SNP shared-window images without `tee_snp_mmio_*` calls are also byte-identical. The gate pins one image with an MMIO window (`b0568b1b…`) and one with MMIO and DMA windows (`bfc3d326…`).

| Limit | Measured | Maximum |
|---|---:|---:|
| `verify_tdx_quote_v5_with_pcs` stack (`--dev` and `--release`) | **84,464 B** | 98,304 B |
| `verify_tdx_quote_v4_with_pcs` stack (`--dev` and `--release`) | **78,560 B** | 81,472 B |
| `silex_cc_verify_gpu_evidence` stack (`--dev` and `--release`) | **57,728 B** | 73,728 B |
| SEV-SNP boot stub, 64 vCPUs | **523 B** | 1,024 B |
| Intel TDX boot stub, 64 vCPUs | **540 B** | 1,024 B |
| IGVM page tables, 64 vCPUs | **30** | 64 |

- The three 64-vCPU rows use eight MMIO windows in separate 512 GiB regions and a 2 MiB DMA window. The SEV-SNP image also has a GHCB page.
- **`TlsWireBuf`:** Unchanged at **108,416 B**.
- No throughput or physical TEE measurements were taken for this release.
- Replay the checks with `SILEX_CACHE_DIR="" SILEX_SIM_SEED=0x511e_7215 cargo test --offline --locked -p silexc --test m135_v215_fuzz_gate`. OpenSSL 3 must be first in `PATH` to sign the quote fixtures. The lockfile has 44 external packages and 54 packages in total.

## Silex v2.14.0 Zero-Regression Verification (`silexc 2.14.0`)

Verified on Apple Silicon with `silexc 2.14.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.13.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,392 B** | +128 B | Not pinned |

- **CUDA verifier stack:** The call chain of `silex_cc_verify_gpu_evidence` in `runtime/silex_gpu_cc_verifier.sx` uses at most **57,728 B** with `--dev` and `--release` (limit 73,728 B). A limit of 57,727 B gives `E0606`.
- **`TlsWireBuf`:** Unchanged at **108,416 B**.
- M131 builds `benchmarks/par_q4_matmul` with `--release --emit=exe --no-cache`. The size pin applies to macOS Arm64. No new throughput or physical TEE measurements were taken.
- Replay the file, guest conversion and TDX MMIO checks with `SILEX_CACHE_DIR="" SILEX_SIM_SEED=0x511e_7214 cargo test --offline --locked --test m131_v214_fuzz_gate`. The lockfile has 44 external packages and 54 packages in total.

## Silex v2.13.0 Zero-Regression Verification (`silexc 2.13.0`)

Verified on Apple Silicon (`arm64 Darwin 27.3.0`) with `silexc 2.13.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.12.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| Private SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Private Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,264 B** | Same size | Not pinned |

- **CUDA verifier stack:** The call chain of `silex_cc_verify_gpu_evidence` in `runtime/silex_gpu_cc_verifier.sx` uses at most **57,728 B** with `--dev` and `--release` (limit 73,728 B). A limit of 57,727 B gives `E0606`.
- **`TlsWireBuf`:** Unchanged at **108,416 B**.
- **`par_q4_matmul` throughput:** Not measured again for this release, because the machine had other work. See the `v2.12.0` result below.
- **AVX-512 VNNI code:** Cross-target disassembly shows 128-bit EVEX `vpdpbusd`, two for each signed dot product. No throughput was measured, because no AVX-512 VNNI CPU was available.

## Silex v2.12.0 Zero-Regression Verification (`silexc 2.12.0`)

Verified on Apple Silicon (`arm64 Darwin 27.3.0`) with `silexc 2.12.0`, `SILEX_CACHE_DIR=""` and `--no-cache`.

| Image or binary | Size | Change from `v2.11.0` | SHA-256 |
|---|---:|---|---|
| Default PVH (`--boot-format=pvh`) | **12,288 B** | Byte-identical | `304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c` |
| SEV-SNP IGVM (`--boot-tee=sev-snp`) | **65,536 B** | Byte-identical | `b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4` |
| Intel TDX IGVM (`--boot-tee=tdx`) | **65,536 B** | Byte-identical | `65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea` |
| `par_q4_matmul` (`--release`, macOS Arm64) | **70,264 B** | `+96 B` from 70,168 B | Not pinned |

- **`par_q4_matmul` size:** The baseline is re-pinned. The 96 added bytes come from `__silex_fs_mmap_ro_strict` and its `geteuid` import in the filesystem runtime.
- **`par_q4_matmul` throughput:** Median **663.49 GOPS** with 8 threads (6.07× scaling, 3.35× Clang `-O3 -pthread` at 198.19 GOPS, 3.62× Rust `-O3` at 183.18 GOPS). Checksums match for `--dev`, `--release`, Clang and Rust. The machine had other work (load average 6.85), and all three programs were slower than in the `v2.11.0` run (709.05, 203.92 and 188.46 GOPS). Repeat the measurement on an idle machine before you compare releases.
- **Verifier stack:** `verify_gpu_evidence_v2` uses at most **56,592 B** with `--dev` and `--release` (limit 73,728 B).
- **AVX-VNNI-INT8 code:** `llvm-objdump` shows 128-bit `vpdpbssd` in the `q8_matmul`, `q4_matmul` and seeded dot product objects for `--cpu-profile=x86-64-vnni-int8`. This is cross-target disassembly evidence. No throughput was measured, because no AVX-VNNI-INT8 CPU was available.

## Silex v2.11.0 Zero-Regression Verification (`silexc 2.11.0`)

Verified on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.11.0`, `SILEX_CACHE_DIR=""`, `--no-cache`):
- **Default PVH & IGVM v1 Micro-VMs (`examples/freestanding_vm/main.sx`):**
  - Default PVH (`--boot-format=pvh`): byte-identical **`12,288 B` (12 KiB)** (`sha256: 304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c`, zero regression vs. `v2.7.0`–`v2.10.0`).
  - Private SEV-SNP IGVM (`--boot-format=igvm --boot-tee=sev-snp`): byte-identical **`65,536 B`** (`sha256: b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4`, zero regression vs. `v2.10.0`).
  - Private Intel TDX IGVM (`--boot-format=igvm --boot-tee=tdx`): deterministic **`65,536 B`** (`sha256: 65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea`, structural + `llvm-objdump` verified in `m116_igvm_tdx_boot`).
- **Multi-Core Sandboxed `MmapRo` + `par_for_chunks` `Q4_0` Matmul (`benchmarks/par_q4_matmul/par_q4_matmul.sx`):** exact **`70,168 B`** binary hitting **`709.05 GOPS`** @ 8T (**6.51×** scaling, **3.48×** Clang `-O3 -pthread` at `203.92 GOPS`, **3.76×** Rust `-O3` at `188.46 GOPS`, bit-exact parity across `--dev` and `--release`).
- **Pure-Silex `std.tee` Verifier Stacks & Fuzz Gate (`m115`–`m119`):** NVIDIA Blackwell 5-cert `DiceTcbInfo` `verify_blackwell_gpu_evidence_v1` max call-chain stack **`55,520 B`** (`<= 73,728 B` ceiling); AMD SEV-SNP v5 `verify_sev_snp_report_with_chain_ex` **`43,648 B`** (`<= 65,536 B` ceiling); Intel TDX dual-CRL `verify_tdx_quote_v4_with_crls` unchanged at **`70,928 B`** (`<= 73,728 B` ceiling); Intel TDX offline signed PCS `verify_tdx_quote_v4_with_pcs` **`81,472 B`** (`<= 98,304 B` ceiling); `TlsWireBuf` unchanged at **`108,416 B`**.

## Silex v2.10.0 Zero-Regression Verification (`silexc 2.10.0`)

Verified on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.10.0`, `SILEX_CACHE_DIR=""`, `--no-cache`):
- **Default PVH Micro-VM (`examples/freestanding_vm/main.sx`):** exact **`12,288 B` (12 KiB)** (`sha256: 304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c`, zero size regression vs. `v2.7.0`–`v2.9.0`, with `EFER.NXE` preserved; pure-Rust IGVM v1 SEV-SNP guest emitter produces deterministic `65,536 B` images verified in `m111_igvm_boot`).
- **Multi-Core Sandboxed `MmapRo` + `par_for_chunks` `Q4_0` Matmul (`benchmarks/par_q4_matmul/par_q4_matmul.sx`):** exact **`70,168 B`** binary hitting **`699.38 GOPS`** @ 8T (**3.38×** Clang `-O3 -pthread` at `207.04 GOPS`, **3.74×** Rust `-O3` at `186.90 GOPS`, bit-exact parity across `--dev` and `--release`).
- **Pure-Silex `std.tee` Verifier Stacks & Fuzz Gate (`m110_gpu_spdm_verify`, `m112a_tee_turin_crl`, `m112b_tdcall_rtmr`, `m113_v210_fuzz_gate`):** NVIDIA Hopper SPDM 1.1 `verify_gpu_evidence_v1` max call-chain stack **`55,168 B`** (`<= 73,728 B` ceiling); generation-tagged AMD Turin `verify_sev_snp_report_with_chain_ex` max call-chain stack **`43,296 B`** (`<= 65,536 B` ceiling); Intel TDX mandatory dual-CRL `verify_tdx_quote_v4_with_crls` max call-chain stack **`70,928 B`** (`<= 73,728 B` ceiling); `tee_tdcall_rtmr_extend` measured ELF `.stack_sizes` **`120 B`** (`>= 112 B` entry-block local); 3-lane `m113_v210_fuzz_gate` (500 mutations + 154 signed policy cases + 8 seeded IGVM images) runs in `~10 s` with 100% bit-exact parity between `--dev` and `--release`.

## Silex v2.9.0 Zero-Regression Verification (`silexc 2.9.0`)

Verified on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.9.0`, `SILEX_CACHE_DIR=""`, `--no-cache`):
- **Default PVH Micro-VM (`examples/freestanding_vm/main.sx`):** exact **`12,288 B` (12 KiB)** (`sha256: 304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c`, zero size regression vs. `v2.7.0`/`v2.8.0`, with `EFER.NXE` preserved; QEMU-verified MMIO + DMA windows in `m102_pvh_mmio_virtio` and `llvm-objdump`-verified `x86_64-unknown-none-elf` TEE intrinsics in `m107_tee_intrinsics`).
- **Multi-Core Sandboxed `MmapRo` + `par_for_chunks` `Q4_0` Matmul (`benchmarks/par_q4_matmul/par_q4_matmul.sx`):** exact **`70,168 B`** binary hitting **`701.30 GOPS`** @ 8T (**6.41×** scaling, **3.34×** Clang `-O3 -pthread` at `209.92 GOPS`, **3.75×** Rust `-O3` at `187.21 GOPS`, bit-exact parity across `--dev` and `--release`).
- **Pure-Silex `std.tee` Chain Verifiers (`m105_tee_chains_dma`, `m108_tee_evidence_fuzz`):** AMD SEV-SNP full ARK→ASK→VCEK + ASK CRL chain verifier max call-chain stack **`40,064 B`**; Intel TDX DCAP Quote v4 + PCK CRL chain verifier max call-chain stack **`65,680 B`** (both within 96 KiB stack budget); 350 labeled seeded cases per backend with 100% bit-exact 64-bit field-digest parity between `--dev` and `--release`.

## Silex v2.8.0 Zero-Regression Verification (`silexc 2.8.0`)

Verified on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.8.0`, `SILEX_CACHE_DIR=""`, `--no-cache`):
- **Default PVH Micro-VM (`examples/freestanding_vm/main.sx`):** exact **`12,288 B` (12 KiB)** (zero size regression vs. `v2.7.0`, with `EFER.NXE` preserved; QEMU-verified MMIO + DMA windows in `m102_pvh_mmio_virtio`).
- **Multi-Core Sandboxed `MmapRo` + `par_for_chunks` `Q4_0` Matmul (`benchmarks/par_q4_matmul/par_q4_matmul.sx`):** exact **`70,168 B`** binary hitting **`680.30 GOPS`** @ 8T (**6.19×** scaling, **3.36×** Clang `-O3 -pthread` at `202.64 GOPS`, **3.67×** Rust `-O3` at `185.48 GOPS`, bit-exact parity across `--dev` and `--release`).

## Silex v2.7.0 Multi-Core `MmapRo` + `par_for_chunks` Quantized SIMD Benchmarks

Measured on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.7.0`), `rustc 1.96.1`, and Apple Clang 21.0.0 using [`benchmarks/run_par_q4_matmul.py`](../benchmarks/run_par_q4_matmul.py), [`benchmarks/run_bf16_matmul.py`](../benchmarks/run_bf16_matmul.py), [`benchmarks/run_q4_matmul.py`](../benchmarks/run_q4_matmul.py), and [`benchmarks/run_v2_2_benchmarks.py`](../benchmarks/run_v2_2_benchmarks.py) (`SILEX_CACHE_DIR=""`, `--no-cache`, bit-exact checksum/output parity verified across Silex `--dev`, Silex `--release`, Clang `-O3`, and Rust `-C opt-level=3`):

### 1. Multi-Core Sandboxed `MmapRo` + `par_for_chunks` `Q4_0` Matrix Multiply (`benchmarks/par_q4_matmul/par_q4_matmul.sx`, M95+M96+M99)

Standalone kernel-confined (`Sandbox` + `Fs[ReadOnly]` + `Thread` + `Clock` + `Stdio` + `Args`) binary (`70,168 B`, zero heap, zero external crates, zero `unsafe`) loading `512 KiB` packed `Q4_0` weights via `fs_mmap_ro` (`mmap_as_slice(m)` → `Slice[u8]@host`) and fanning out 4-column register-blocked `dot_q4_4col` across `256×1024, K=1024` (`536.87 M` ops/iter, `64` disjoint 4-row chunks):

| Threads | Silex `v2.7.0` `--release` (GOPS) | Scaling vs 1T | Clang `-O3 -pthread` (GOPS) | Rust `-C opt-level=3` (GOPS) | Silex vs Clang / Rust |
|---:|---:|---:|---:|---:|---|
| 1 | **110.74** | 1.00× | 31.20 | 31.20 | **3.55×** Clang / **3.55×** Rust |
| 2 | **216.09** | 1.95× | 60.48 | 59.99 | **3.57×** Clang / **3.60×** Rust |
| 4 | **420.38** | 3.80× | 119.54 | 118.87 | **3.52×** Clang / **3.54×** Rust |
| 8 | **709.93** | **6.41×** | 209.98 | 186.72 | **3.38×** Clang / **3.80×** Rust |

*Silex `--dev` (Cranelift) parity check:* `4.02 GOPS` (1T) / `15.03 GOPS` (4T) with bit-exact FNV-1a checksum parity against Silex `--release`, Clang `-O3 -pthread`, and Rust `-C opt-level=3`.

### 2. Single-Core `bf16`, `Q4_0`, `Q8_0` & PVH Micro-VM Zero-Regression Check (`silexc 2.7.0`)

| Kernel / Image | Matrix / Target | Stripped `.o` / Image | Silex `v2.7.0` `--release` | Baseline Comparison |
|---|---|---:|---:|---|
| `bf16_matmul.sx` | `128×128×512` | **2,040 B** | **41.23 GFLOPS** | **4.83×** Clang (`8.53`), **7.81×** Rust (`5.28`) |
| `q4_matmul.sx` | `64×64×1024` | **1,968 B** | **107.78 GOPS** | **14.55×** Clang (`7.41`), **3.81×** Rust (`28.32`) |
| `q8_matmul.sx` | `128×128×1024` | **1,376 B** | **145.26 GOPS** *(post-8T thermal)* | **1.40×** Clang (`103.88`), **2.74×** Rust (`53.09`) |
| `freestanding_vm/main.sx` | `x86_64-unknown-none-elf` PVH | **12,288 B (12 KiB)** | `43.94 ms` compile | 4 KiB hardware `W^X` paging + stack guard page |

---

## Silex v2.6.0 Portable `bf16` C-ABI, Register-Only `SIMD_BF16X8_TO_F32X8`, & Quantized SIMD Benchmarks

Measured on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.6.0`), `rustc 1.96.1`, and Apple Clang 21.0.0 using [`benchmarks/run_bf16_matmul.py`](../benchmarks/run_bf16_matmul.py), [`benchmarks/run_q4_matmul.py`](../benchmarks/run_q4_matmul.py), and [`benchmarks/run_v2_2_benchmarks.py`](../benchmarks/run_v2_2_benchmarks.py) (`SILEX_CACHE_DIR=""`, `--no-cache`, bit-exact output parity verified against C/Rust reference implementations):

### 1. Register-Blocked `v8bf16` Matrix Multiply (`benchmarks/systems/bf16_matmul.sx`, M90)

| Implementation | Matrix (`M×N×K`) | Stripped `.o` | Throughput | Notes |
|---|---|---:|---:|---|
| Silex `v2.6.0` `--dev` (Cranelift) | `128×128×512` | 9,720 B | 1.02 GFLOPS | `2.27×` over `v2.5.0`; bit-exact RNE parity (`1×1`, `1×4`, `1×5`, `±inf` narrowing overflow, 2-byte aligned offsets) |
| Silex `v2.6.0` `--release` (LLVM `-O3`) | `128×128×512` | **2,040 B** | **41.15 GFLOPS** | Direct `Slice[bf16]` C-ABI (`uint16_t*`), register-only `SIMD_BF16X8_TO_F32X8` (`align 2`), 4-col blocking, 0 inner-loop bounds traps |
| Clang C (`-O3 -ffp-contract=off`) | `128×128×512` | — | 8.56 GFLOPS | Unfused `mul + add` reference |
| Rust (`-C opt-level=3`) | `128×128×512` | — | 5.26 GFLOPS | Unfused `mul + add` reference |

**Measured M90 impact vs. `v2.5.0`:** Enabling portable `Slice[bf16]`/`MutSlice[bf16]` C-ABI (`uint16_t*`), replacing the 8-lane scalar widen loop with register-only `IrInst::SIMD_BF16X8_TO_F32X8` (`zext <8 x i16> -> shl 16 -> bitcast <8 x float>`, `align 2`), and upgrading `bf16_matmul.sx` to 4-column register blocking lifts `128×128×512` throughput **`9.96×`** over `v2.5.0` (`4.13` → **`41.15 GFLOPS`**) — **`4.81×`** faster than Clang `-O3` (`8.56 GFLOPS`) and **`7.82×`** faster than `rustc -C opt-level=3` (`5.26 GFLOPS`), with 100% bit-exact RNE parity across both backends.

### 2. Vectorized Register-Blocked `Q4_0` & `Q8_0` Matrix Multiply (Zero-Regression Check)

| Kernel & Implementation | Matrix (`M×N×K`) | Compile (`--no-cache`) | Stripped `.o` | Latency (p50 / p99) | Throughput |
|---|---|---:|---:|---:|---:|
| `q4_matmul.sx` Silex `v2.6.0` `--release` | `64×64×1024` | — | **1,968 B** | — | **105.57 GOPS** (`11.33×` Clang, `3.85×` Rust) |
| `q8_matmul.sx` Silex `v2.6.0` `--release` | `64×64×1024` | 48.87 ms | **1,376 B** | **35.00 / 89.00 µs** | **239.67 GOPS** (`2.11×` Clang, `3.57×` Rust) |
| `q8_matmul.sx` Silex `v2.6.0` `--release` | `128×128×1024` | 48.87 ms | **1,376 B** | **155.00 / 157.00 µs** | **216.48 GOPS** (`1.92×` Clang, `3.23×` Rust) |
| `q8_matmul.sx` Clang C (`-O3`) | `128×128×1024` | — | — | 298.00 / 325.00 µs | 112.60 GOPS |
| `q8_matmul.sx` Rust (`-C opt-level=3`) | `128×128×1024` | — | — | 500.00 / 512.00 µs | 67.11 GOPS |

### 3. Freestanding x86-64 PVH Micro-VM Image (`examples/freestanding_vm/main.sx`)

| Target & Format | Compile (`--no-cache`) | Final Bootable Image Size | Notes |
|---|---:|---:|---|
| `x86_64-unknown-none-elf` `--freestanding --release --emit=exe --boot-format=pvh` | 38.94 ms | **12,288 B (12 KiB)** | Pure-Rust ELF64 builder, zero external linker, 4 KiB hardware `W^X` paging + unmapped stack guard page |

---

## Silex v2.5.0 Vectorized Q4 Unpack, Register-Blocked Quantized SIMD & `v8bf16` Benchmarks

Measured on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.5.0`), `rustc 1.96.1`, and Apple Clang 21.0.0 using [`benchmarks/run_q4_matmul.py`](../benchmarks/run_q4_matmul.py), [`benchmarks/run_bf16_matmul.py`](../benchmarks/run_bf16_matmul.py), and [`benchmarks/run_v2_2_benchmarks.py`](../benchmarks/run_v2_2_benchmarks.py) (`SILEX_CACHE_DIR=""`, `--no-cache`, bit-exact output parity verified against C/Rust reference implementations):

### 1. Vectorized Register-Blocked `Q4_0` Matrix Multiply (`benchmarks/systems/q4_matmul.sx`, M86)

| Implementation | Matrix (`M×N×K`) | Stripped `.o` | Throughput |
|---|---|---:|---:|
| Silex `v2.5.0` `--dev` (Cranelift) | `64×64×1024` | 9,200 B | 3.84 GOPS |
| Silex `v2.5.0` `--release` (LLVM `-O3`) | `64×64×1024` | **1,968 B** | **104.91 GOPS** |
| Clang C (`-O3`) | `64×64×1024` | — | 7.47 GOPS |
| Rust (`-C opt-level=3`) | `64×64×1024` | — | 27.76 GOPS |

**Measured M86 impact vs. `v2.4.0`:** Replacing the scalar byte-unpack stack slot in `SimdDotAccQ4x16` with `IrType::V8I8` (`load <8 x i8>, align 1`) + register-only `IrInst::SIMD_UNPACK_Q4X16` (`and 15`, `lshr 4`, `shufflevector <8 x i8>`, `sub 8` feeding `sdot.4s`) and upgrading `q4_matmul.sx` to 4-column register blocking lifts `64×64×1024` throughput **`6.67×`** over `v2.4.0` (`15.73` → **`104.91 GOPS`**) — **`14.04×`** faster than Clang `-O3` (`7.47 GOPS`) and **`3.78×`** faster than `rustc -C opt-level=3` (`27.76 GOPS`), with bit-exact output parity across both backends.

### 2. Register-Blocked `Q8_0` Matrix Multiply (`benchmarks/systems/q8_matmul.sx`, Zero-Regression Check)

| Implementation | Matrix (`M×N×K`) | Compile (`--no-cache`) | Stripped `.o` | Latency (p50 / p99) | Throughput |
|---|---|---:|---:|---:|---:|
| Silex `v2.5.0` `--dev` (Cranelift) | `64×64×1024` | 15.65 ms | 9,416 B | 2,818.00 / 4,157.00 µs | 2.98 GOPS |
| Silex `v2.5.0` `--release` (LLVM `-O3`) | `64×64×1024` | 52.97 ms | **1,376 B** | **78.00 / 88.00 µs** | **107.55 GOPS** |
| Silex `v2.5.0` `--release` (LLVM `-O3`) | `128×128×1024` | 52.97 ms | **1,376 B** | **155.00 / 258.00 µs** | **216.48 GOPS** |
| Rust (`-C opt-level=3`) | `128×128×1024` | — | — | 694.00 / 842.00 µs | 48.35 GOPS |
| Clang C (`-O3`) | `128×128×1024` | — | — | 353.00 / 397.00 µs | 95.06 GOPS |

### 3. Deterministic `v8bf16` Matrix Multiply (`benchmarks/systems/bf16_matmul.sx`, M86)

| Implementation | Matrix (`M×N×K`) | Stripped `.o` | Throughput | Notes |
|---|---|---:|---:|---|
| Silex `v2.5.0` `--dev` (Cranelift) | `128×128×512` | 4,720 B | 0.45 GFLOPS | Bit-exact RNE `bf16` parity (`5×13×24`, `2×3×520`, ties/overflow/subnormals/NaN) |
| Silex `v2.5.0` `--release` (LLVM `-O3`) | `128×128×512` | **1,112 B** | **4.13 GFLOPS** | Stages `u16` → `[bf16; 8]` per output cell at the C ABI (`Slice[u16]`); zero bounds checks in verified SIMD inner loop |
| Clang C (`-O3 -ffp-contract=off`) | `128×128×512` | — | 8.43 GFLOPS | Reads `u16` directly without per-cell staging copy |
| Rust (`-C opt-level=3`) | `128×128×512` | — | 5.25 GFLOPS | Reads `u16` directly without per-cell staging copy |

*Note:* Because Silex's C ABI currently passes `Slice[u16]` rather than `Slice[bf16]`, `bf16_matmul.sx` copies `u16` inputs into `[bf16; 8]` tiles per output cell inside the timed call, so the `4.13 GFLOPS` figure includes that staging copy overhead (unlike the C and Rust references).

### 4. Freestanding x86-64 PVH Micro-VM Image (`examples/freestanding_vm/main.sx`)

| Target & Format | Compile (`--no-cache`) | Final Bootable Image Size | Notes |
|---|---:|---:|---|
| `x86_64-unknown-none-elf` `--freestanding --release --emit=exe --boot-format=pvh` | 43.72 ms | **12,288 B (12 KiB)** | Pure-Rust ELF64 builder, zero external linker, 4 KiB hardware `W^X` paging + unmapped stack guard page |

---

## Silex v2.4.0 Register-Blocked Quantized SIMD (`Q8_0` & `Q4_0`) & Micro-VM Benchmarks

Measured on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.4.0`), `rustc 1.96.1`, and Apple Clang 21.0.0 using [`benchmarks/run_v2_2_benchmarks.py`](../benchmarks/run_v2_2_benchmarks.py) and [`benchmarks/run_q4_matmul.py`](../benchmarks/run_q4_matmul.py) (`SILEX_CACHE_DIR=""`, `--no-cache`, bit-exact output parity verified against C/Rust reference implementations):

### 1. Register-Blocked `Q8_0` Matrix Multiply (`benchmarks/systems/q8_matmul.sx`, M83)

| Implementation | Matrix (`M×N×K`) | Compile (median of 5) | Stripped `.o` | Latency (p50 / p99) | Throughput |
|---|---|---:|---:|---:|---:|
| Silex `v2.4.0` `--dev` (Cranelift) | `64×64×1024` | 24.01 ms | 9,416 B | 2,936.00 / 3,097.00 µs | 2.86 GOPS |
| Silex `v2.4.0` `--release` (LLVM `-O3`) | `64×64×1024` | 62.82 ms | **1,376 B** | **37.00 / 39.00 µs** | **226.72 GOPS** |
| Rust (`-C opt-level=3`) | `64×64×1024` | — | — | 126.00 / 137.00 µs | 66.58 GOPS |
| Clang C (`-O3`) | `64×64×1024` | — | — | 79.00 / 82.00 µs | 106.18 GOPS |
| Silex `v2.4.0` `--release` (LLVM `-O3`) | `128×128×1024` | 62.82 ms | **1,376 B** | **157.00 / 166.00 µs** | **213.72 GOPS** |
| Rust (`-C opt-level=3`) | `128×128×1024` | — | — | 503.00 / 512.00 µs | 66.71 GOPS |
| Clang C (`-O3`) | `128×128×1024` | — | — | 300.00 / 306.00 µs | 111.85 GOPS |

**Measured M83 impact vs. `v2.3.0`:** Upgrading `q8_matmul.sx` to a verified 4-column register-blocked inner loop (`dot_row_4col` loading each 16-byte `A` block once across 4 `v4i32` `sdot.4s` accumulators with strictly non-wrapping `base + k * c + d` bounds/overflow elision and `simd_store_i32x4`) emits 5 vector loads, 4 `sdot.4s` instructions, and **0** inner-loop `brk`/`udf` traps — lifting `128×128×1024` throughput **2.81×** over `v2.3.0` (`76.09` → **`213.72 GOPS`**), **1.91×** faster than Clang `-O3` (`111.85 GOPS`) and **3.20×** faster than `rustc -C opt-level=3` (`66.71 GOPS`).

### 2. Quantized `Q4_0` Matrix Multiply with `v8bf16` Scales (`benchmarks/systems/q4_matmul.sx`, M83)

| Implementation | Matrix (`M×N×K`) | Throughput |
|---|---|---:|
| Silex `v2.4.0` `--dev` (Cranelift) | `64×64×1024` | 2.84 GOPS |
| Silex `v2.4.0` `--release` (LLVM `-O3`) | `64×64×1024` | **15.73 GOPS** |
| Clang C (`-O3`) | `64×64×1024` | 9.77 GOPS |
| Rust (`-C opt-level=3`) | `64×64×1024` | 27.31 GOPS |

### 3. Freestanding x86-64 PVH Micro-VM Image (`examples/freestanding_vm/main.sx`)

| Target & Format | Compile (median of 5, `--no-cache`) | Final Bootable Image Size | Notes |
|---|---:|---:|---|
| `x86_64-unknown-none-elf` `--freestanding --release --emit=exe --boot-format=pvh` | 53.53 ms | **12,288 B (12 KiB)** | Pure-Rust ELF64 builder, zero external linker, 4 KiB hardware `W^X` paging + unmapped stack guard page |

---

## Silex v2.3.0 Vector-Accumulating SIMD & Bounds-Elided Benchmarks

Measured on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.3.0`), `rustc 1.96.1`, and Apple Clang 21.0.0 using [`benchmarks/run_v2_2_benchmarks.py`](../benchmarks/run_v2_2_benchmarks.py) (`SILEX_CACHE_DIR=""`, `--no-cache`, bit-exact output parity verified against C/Rust reference implementations):

### 1. Quantized `Q8_0` Matrix Multiply (`benchmarks/systems/q8_matmul.sx`, M78)

| Implementation | Matrix (`M×N×K`) | Compile (median of 5) | Stripped `.o` | Latency (p50 / p99) | Throughput |
|---|---|---:|---:|---:|---:|
| Silex `v2.3.0` `--dev` (Cranelift) | `64×64×1024` | 12.80 ms | 3,320 B | 3,328.00 / 4,202.00 µs | 2.52 GOPS |
| Silex `v2.3.0` `--release` (LLVM `-O3`) | `64×64×1024` | 47.13 ms | **872 B** | **176.00 / 254.00 µs** | **47.66 GOPS** |
| Rust (`-C opt-level=3`) | `64×64×1024` | — | — | 235.00 / 261.00 µs | 35.70 GOPS |
| Clang C (`-O3`) | `64×64×1024` | — | — | 132.00 / 145.00 µs | 63.55 GOPS |
| Silex `v2.3.0` `--release` (LLVM `-O3`) | `128×128×1024` | 47.13 ms | **872 B** | **441.00 / 483.00 µs** | **76.09 GOPS** |
| Rust (`-C opt-level=3`) | `128×128×1024` | — | — | 541.00 / 592.00 µs | 62.02 GOPS |
| Clang C (`-O3`) | `128×128×1024` | — | — | 297.00 / 307.00 µs | 112.98 GOPS |

**Measured M78 impact vs. `v2.2.0`:** Replacing per-block scalar `simd_dot_i8x16` reduction with vector-accumulating `simd_dot_acc_i8x16` (`@llvm.aarch64.neon.sdot.v4i32.v16i8`), single post-loop `simd_hadd_i32x4`, and sound non-wrapping scaled-loop bounds-check elision reduced `dot_row` on Apple Silicon to a 5-instruction inner loop (`ldr`, `ldr`, `sdot.4s`, `subs`, `b.ne`) with **0** inner-loop bounds traps, improving throughput by **2.84×** (`16.81` → `47.66` GOPS on `64×64×1024`) and **2.53×** (`30.07` → `76.09` GOPS on `128×128×1024`, ahead of `rustc -C opt-level=3` at `62.02` GOPS) while shrinking the stripped object from `984 B` to **`872 B`**.

### 2. Freestanding x86-64 PVH Micro-VM Image (`examples/freestanding_vm/main.sx`)

| Target & Format | Compile (median of 5, `--no-cache`) | Final Bootable Image Size | Notes |
|---|---:|---:|---|
| `x86_64-unknown-none-elf` `--freestanding --release --emit=exe --boot-format=pvh` | 43.01 ms | **12,288 B (12 KiB)** | Pure-Rust ELF64 builder, zero external linker, 4 KiB hardware `W^X` paging + unmapped stack guard page |

---

## Silex v2.2.0 SIMD & Freestanding Micro-VM Benchmarks

Measured on Apple Silicon (`arm64 Darwin 27.3.0`) with `target/release/silexc` (`silexc 2.2.0`), `rustc 1.96.1`, and Apple Clang 21.0.0 using [`benchmarks/run_v2_2_benchmarks.py`](../benchmarks/run_v2_2_benchmarks.py) (`SILEX_CACHE_DIR=""`, `--no-cache`, bit-exact output parity verified against C/Rust reference implementations):

### 1. Quantized `Q8_0` Matrix Multiply (`benchmarks/systems/q8_matmul.sx`)

| Implementation | Matrix (`M×N×K`) | Compile (median of 5) | Stripped `.o` | Latency (p50 / p99) | Throughput |
|---|---|---:|---:|---:|---:|
| Silex `--dev` (Cranelift) | `64×64×1024` | 13.90 ms | 2,240 B | 2,900.00 / 4,876.00 µs | 2.89 GOPS |
| Silex `--release` (LLVM `-O3`) | `64×64×1024` | 50.81 ms | 984 B | 499.00 / 582.00 µs | 16.81 GOPS |
| Rust (`-C opt-level=3`) | `64×64×1024` | — | — | 169.00 / 192.00 µs | 49.64 GOPS |
| Clang C (`-O3`) | `64×64×1024` | — | — | 100.00 / 114.00 µs | 83.89 GOPS |
| Silex `--release` (LLVM `-O3`) | `128×128×1024` | 50.81 ms | 984 B | 1,116.00 / 1,257.00 µs | 30.07 GOPS |
| Rust (`-C opt-level=3`) | `128×128×1024` | — | — | 477.00 / 594.00 µs | 70.34 GOPS |
| Clang C (`-O3`) | `128×128×1024` | — | — | 296.00 / 327.00 µs | 113.36 GOPS |

**Empirical disassembly findings feeding `v2.3.0`:** On `arm64`, `silexc --release` already lowers `simd_dot_i8x16` to hardware NEON `sdot.4s`. The gap vs. Clang `-O3` (`30.07` vs. `113.36` GOPS) comes from two concrete compiler opportunities: (1) `simd_dot_i8x16` reduces to a scalar `i32` (`addv.4s` + `fmov` to GPR) on every 16-byte block instead of accumulating in a `v4i32` vector register across the `k` loop and reducing once; and (2) `simd_load_i8x16` does not yet elide inner-loop slice/pointer bounds checks when proven by `requires` contracts. Both are targeted for `v2.3.0`.

### 2. Freestanding x86-64 PVH Micro-VM Image (`examples/freestanding_vm/main.sx`)

| Target & Format | Compile (median of 5, `--no-cache`) | Final Bootable Image Size | Notes |
|---|---:|---:|---|
| `x86_64-unknown-none-elf` `--freestanding --release --emit=exe --boot-format=pvh` | 42.87 ms | **12,288 B (12 KiB)** | Pure-Rust ELF64 builder, zero external linker, 4 KiB hardware `W^X` paging + unmapped stack guard page |

---

## Historical v1.0.0 benchmarks — Native object cache

These are local wall times on Apple Silicon (arm64 Darwin 27.3.0) with rustc 1.96.1, Apple Clang 21.0.0, LLD 22.1.2 and Node v24.15.0. All runs used `target/release/silexc`. See [GETTING_STARTED.md](GETTING_STARTED.md) for reproduction prerequisites.

First, build each source in `benchmarks/systems/` with `build SOURCE --release --emit=obj,lib --out OUT`. Use separate output directories. Run once with `--no-cache`, then twice with `--cache-dir CACHE --stats` in a fresh cache. Each workload gave one `cache: miss` and one `cache: hit`. Both the object and archive matched the uncached bytes on both runs.

| Workload | Modules | Cold median | Warm median | Uncached median | Object / archive bytes |
|---|---|---:|---:|---:|---:|
| `verified_slice_parser.sx` | Single | 377.78 ms | 27.90 ms | 36.76 ms | 488 / 712 |
| `dma_mpsc64.sx` | Includes `core.dma_mpsc` | 398.13 ms | 31.79 ms | 56.84 ms | 3,440 / 3,640 |

For timing, omit `--stats`. Use 11 new directories per source. In each directory, run cold, warm with the same cache, then uncached. Use a separate output path for each build. Measure each process from launch through exit with Python `perf_counter_ns` and take the median of each column. This includes startup, verification, Clang hashing for cache admission and output writes. Cold refers to the Silex cache only. On this host a warm hit saved 8.86 ms for the parser and 25.05 ms for the ring. The first cache write took longer than an uncached build for both workloads.

## Uncached workloads

| Operation | Median of 11 |
|---|---:|
| Native release build of the parser with the ASCII prefix proof | 36.76 ms |
| Native release build of the 64-byte MPSC ring workload | 56.84 ms |
| WASI relay release build and link (2,716 bytes) | 62.47 ms |
| Node launch and five relay cases | 25.06 ms |

The native times use the uncached runs above. The parser retains the three header proofs. Its separate `ascii_prefix` loop proves `(forall i in 0..k: buf[i] <= 127)` at entry and after each update. This measures compiler work only. The binary parser still accepts arbitrary payload bytes.

For each relay run, use a fresh directory and run `silexc build benchmarks/wasi_fs_relay/wasi_sandbox_relay.sx --release --no-cache --target wasm32-wasip1 --require-wasm-tools --emit=wasm --out OUT`. In that directory, run `node -e` with the [M48 harness](../crates/silexc/tests/m48.rs) and change its module filename to `wasi_sandbox_relay.wasm`. Time the two processes separately. Node creates the preopens, limits transfers to one byte and checks output, status and both closes for valid, partial, malformed, nonprintable and empty input.

## Historical Phase 9 checks

The [relay](../benchmarks/systems/verified_ring_codec.sx) reads eight bytes through a generic trait method and proves descent of the checksum loop. The [DMA loopback](../benchmarks/systems/dma_ring64.sx) uses a coherent 64-byte aligned window of at least 140 bytes. It transfers a countdown through two slots and checks the completion counter with fetch-add and CAS. Its Silex test checks the window boundary. The native test supplies aligned memory. Run `cargo test --offline --locked -p silexc --test m41` for these workloads and portable DWARF checks. M40 tests exercise linear `WasiFd` file I/O and reject raw access outside stdio.

The v0.9.0 run on Apple Silicon with Rust 1.96.1 and Apple Clang 21 measured these local times. Check times are medians of 11 runs. Object sizes exclude debug data.

| Workload | Cold check | Warm check | Dev build / bytes | Release build / bytes |
|---|---:|---:|---:|---:|
| Frame relay | 9.58 ms | 3.41 ms | 11.24 ms / 5,616 | 57.33 ms / 2,864 |
| 64-byte SPSC ring | 7.70 ms | 3.24 ms | 10.02 ms / 6,968 | 40.71 ms / 1,160 |

## Earlier v0.8 frame codec and DMA descriptor ring

Run `cargo build --offline --locked --release -p silexc` and then `python3 benchmarks/run_benchmarks.py`. The runner starts a new compiler process for each check. Each of 11 pairs uses a fresh directory for a cold miss and the same directory for a warm hit. The timer includes process startup, admission and cache I/O. The runner checks both status lines. These local times give no release assurance.

The following measurements used macOS 27.3 on Apple Silicon, Rust 1.96.1 and Apple Clang 21.0.0. Check times are medians. Build times and stripped object sizes are single observations.

| Workload | Cold check | Warm check | Dev build / bytes | Release build / bytes |
|---|---:|---:|---:|---:|
| Eight-byte frame relay | 8.93 ms | 3.31 ms | 12.39 ms / 5,576 | 48.13 ms / 2,960 |
| DMA descriptor loopback | 7.77 ms | 3.11 ms | 9.47 ms / 6,912 | 39.28 ms / 1,408 |

The relay validates an XOR checksum, queues the payload and encodes it again. The runner isolates `frame_checksum` in LLVM IR. It requires the loop comparison, byte load and XOR, with zero unsigned bounds guards. This result applies only to that loop. The codec still checks frame lengths.

The DMA workload transfers a pair of 32-bit fields through eight slots. The runner checks volatile slots and atomic cursors in freestanding x86-64, AArch64 and RV32IMAC IR. Linux CI also builds objects. These checks do not measure device throughput.

## Earlier v0.7 host benchmarks

Run from the repository root with the locked dependencies in the Cargo cache. The harness uses Python 3, Rust, Clang, `nm` and `strip`. It builds the workloads in a temporary directory under `target` and checks each result.

```sh
cargo build --offline --locked --release -p silexc
./target/release/silexc fmt --check benchmarks/systems benchmarks/wasi benchmarks/wasi_fs benchmarks/dynamo-confidential/silex crates/silexc/core
./benchmarks/run_benchmarks.py
```

## Phase 7 measurements

On Apple Silicon with macOS 27.3, Apple Clang 21.0.0, Rust 1.96.1 and silexc 0.7.0, each workload made zero heap allocations in 10,000 timed calls. The table gives nanoseconds per call for 1,000 batches of 64 calls. Single calls can finish within one timer tick.

| Workload | Backend | Compile ms | Stripped bytes | Batch p50 | Batch p99 |
|---|---|---:|---:|---:|---:|
| Frame cursor | dev | 7.71 | 1,512 | 7.81 | 11.08 |
| Frame cursor | release | 31.38 | 472 | 1.95 | 3.91 |
| Host pipeline | dev | 8.21 | 1,120 | 5.86 | 7.81 |
| Host pipeline | release | 30.98 | 552 | 1.95 | 2.61 |

The [cursor](../benchmarks/systems/verified_frame_cursor.sx) skips a four-byte header and reads a big-endian word. The runner removes the contracts in a temporary copy. LLVM IR retains four unsigned pointer-width index guards in that copy and zero in the verified version. The [pipeline](../benchmarks/systems/spsc_host_pipeline.sx) passes one sample through split host endpoints and checks an aligned DMA status word. The benchmark uses local memory for the device window.

Run `python3 benchmarks/run_benchmarks.py <native-triple>` to build both objects and archives with M26 verification and check three source mutations and reject WASI calls on the native target. Run `SILEX_REQUIRE_WASM_TOOLS=1 cargo test --offline --locked -p silexc --test m33` with Node, Clang and wasm-ld available. The [stream workload](../benchmarks/wasi_fs/wasi_stream_hash.sx) uses only Fs ReadWrite at root `/`. The Node host checks both imports, a SHA-256 reference digest, short transfers, invalid counts, zero progress and host errors. It measures correctness only.

## Phase 6 measurements

The 2026-12-21 run used an Apple Silicon host (arm64, macOS 27.3, Darwin 27.3.0), Apple Clang 21.0.0 (clang-2100.5.3.3), rustc 1.96.1 (31fca3adb) and silexc 0.6.0. Both Silex profiles use the same optimized compiler executable.

| Workload | Backend | Compile ms | Stripped .o bytes | p50 ns | p99 ns | Heap allocations per call |
|---|---|---:|---:|---:|---:|---:|
| Ring and MMIO | Cranelift dev | 9.10 | 2,040 | 167 | 209 | 0 |
| Ring and MMIO | LLVM -O3 | 36.46 | 824 | 42 | 84 | 0 |
| Full WAL tree | Cranelift dev | 12.23 | 8,264 | 9,167 | 14,042 | 0 |
| Full WAL tree | LLVM -O3 | 62.75 | 5,296 | 2,208 | 2,459 | 0 |
| Framed codec | Cranelift dev | 12.71 | 8,352 | 2,000 | 2,459 | 0 |
| Framed codec | LLVM -O3 | 63.10 | 4,488 | 500 | 667 | 0 |
| Verified slice parser | Cranelift dev | 8.33 | 1,144 | 0 | 42 | 0 |
| Verified slice parser | LLVM -O3 | 31.35 | 448 | 0 | 42 | 0 |
| State root | Cranelift dev | 11.57 | 6,752 | 917 | 1,083 | 0 |
| State root | LLVM -O3 | 59.41 | 3,616 | 167 | 209 | 0 |
| Dynamo | Cranelift dev | 43.81 | 35,080 | 42 | 84 | 0 |
| Dynamo | LLVM -O3 | 214.92 | 18,344 | 0 | 42 | 0 |
| Dynamo | Rust -O | 155.02 | 16,232 | 42 | 84 | 1 |

The host clock advanced in steps of about 42 ns. The harness also timed 1,000 batches of 64 calls per row and divided each duration by 64. The table below shows percentiles of those batch averages. They give more detail for fast operations. An individual call can take longer than the batch average.

| Workload | Dev p50 / p99 (ns per call) | Release p50 / p99 | Rust p50 / p99 |
|---|---:|---:|---:|
| Ring and MMIO | 156.25 / 233.72 | 42.31 / 108.08 | — |
| Full WAL tree | 9189.45 / 9779.94 | 1916.67 / 2272.14 | — |
| Framed codec | 1990.23 / 2257.81 | 442.70 / 588.55 | — |
| Verified slice parser | 3.27 / 5.22 | 1.30 / 1.31 | — |
| State root | 928.39 / 1108.72 | 172.53 / 248.69 | — |
| Dynamo | 61.84 / 74.22 | 14.98 / 54.69 | 38.42 / 50.12 |

## Contract and WASI checks

The [verified slice parser](../benchmarks/systems/verified_slice_parser.sx) reads a nonzero tag and a big-endian 16-bit length. The timed call starts at offset 1 and skips a 256-byte payload. It returns 260. The runner also checks an empty payload, a reserved tag, a truncated header, a truncated payload and the maximum offset. A zero time in the table means the call finished within one clock tick.

The harness removes only the helper contract from a temporary copy and compares release LLVM IR before Clang optimization. Each of the three indexed reads has an unsigned `icmp uge i64` guard without contracts. With the contract, none remain (arithmetic overflow traps on `off + 1` and `off + 2` remain in the contracted IR). This gives **0 of 3 checks elided without contracts and 3 of 3 with contracts**. Both timed objects passed native verification. Each profile recorded zero allocations over 10,000 calls.

The [WASI workload](../benchmarks/wasi/wasi_entropy.sx) has its own package with only Clock and Rng grants. It hashes an eight-byte little-endian timestamp followed by 32 random bytes. M29 checks the exact two function imports, `wasi_snapshot_preview1.clock_time_get` and `wasi_snapshot_preview1.random_get`. A deterministic Node host compares all 32 output bytes with Node SHA-256. Invalid clock IDs, short buffers and host errors leave the output unchanged. This is a correctness check with stub inputs. It does not measure host entropy quality or latency.

```sh
SILEX_REQUIRE_WASM_TOOLS=1 cargo test --offline --locked -p silexc --test m28 --test m29
```

## State root cross-target checks

The Python harness builds release LLVM IR and checks the target, pointer layout and maximum call chain. These checks produce no latency measurements.

| Target | Harness result | Pointer width | Maximum call chain |
|---|---|---:|---:|
| `riscv32imac-unknown-none-elf` | IR emission & 32-bit layout verified (ELF32 RISC-V object verified in Linux CI) | 32 bits | 3,680 bytes |
| `wasm32-unknown-unknown` | IR emission & 32-bit layout verified | 32 bits | 3,680 bytes |
| `wasm32-wasip1` | IR emission & 32-bit layout verified | 32 bits | 3,680 bytes |

The RV32 build requires `--freestanding`. LLVM uses the triple `riscv32-unknown-none-elf`. Apple Clang on this host has no RV32 backend. The Linux CI entry above identifies where the object check runs. The workflow checks the ELF class, machine and object type with `readelf`. No RV32 board was used.

On macOS, Apple Clang 21 and LLD 22.1.2 linked both WASM modules. Node confirmed zero imports and checked the state roots against SHA-256. The Linux workflow uses Clang 18 and LLD 18 for these checks (verified green on hosted Linux CI for `b94818b`; v0.6.0 five-profile hosted run pending integration).

## What each row measures

- [Ring and MMIO](../benchmarks/systems/ringbuf_mmio.sx) initializes a 16-slot ring and pushes 17 frames. The same sample includes a write, fence and read in an aligned host register window. This measures host code without physical sensor latency.
- [WAL](../benchmarks/systems/wal_merkle.sx) checks a valid 40-byte header against four ordered eight-byte records. Each call to `verify_tree` computes four SHA-256 leaves and three parent hashes, then checks the root, marker and block number.
- [Framed codec](../benchmarks/systems/framed_codec.sx) appends a length byte, payload bytes 0 through 31 and a SHA-256 tag to an arena-backed vector. The decoder checks the length and all 32 tag bytes. The decoder takes one complete frame. A zero length byte means an empty payload for a 33-byte frame and a 256-byte payload for a 289-byte frame. Outside the timed loop, the runner checks 0-, 255- and 256-byte payloads against Rust SHA-256. It checks rejection of 257-byte payloads, truncated frames, wrong lengths and changes to the payload or tag.
- [State root](../benchmarks/systems/state_root.sx) hashes the little-endian 32-bit seed `0x12345678` and round `7`. The runner checks all four 64-bit words against `deff9848beb90f64e78eb4f324c6ed39dbe5227e36c520d79e87517661000080` before timing one full hash that returns word zero.
- [Dynamo](../benchmarks/dynamo-confidential/) build times and sizes cover all four Silex modules or the Rust reference library. The Rust library also contains the callback, FFI and allocator support code. Sizes exclude the executable and system libraries. Latency covers one padding header parse of `req=1024;res=2048;jitter=50` with all three results checked. It does not measure an entire inference request.

The harness times one object build per row with a monotonic clock. This includes compiler startup and excludes stripping and runner linking. The Dynamo Silex row sums four object sizes and times four sequential compiler processes. The Rust reference uses one `rustc -O -Ccodegen-units=1 --emit=obj` invocation. The harness runs `strip -x` on copies to remove local symbols and preserve external symbols.

Each row uses 1,000 warm-up calls and 10,000 individually timed calls. The runner sorts the samples and reports the nearest-rank percentiles. Timer overhead is included. Short calls approach the timer resolution, so small differences have limited meaning. These measurements are a single host run.

The Rust counting allocator covers the 10,000 individually timed calls. The harness also checks undefined symbols with `nm -u` on each timed Silex object. It rejects imports outside the memory copy, memory fill and stack probe routines. This checks for direct native allocation calls that the Rust allocator would miss.

## Standalone parity checks

```sh
SILEX_PROFILE=dev cargo test --offline --locked --manifest-path benchmarks/dynamo-confidential/Cargo.toml
SILEX_PROFILE=release cargo test --offline --locked --manifest-path benchmarks/dynamo-confidential/Cargo.toml
```

The standalone tests exercise padding, guardrail, receipts and peer attestation. Live Dynamo tests require the separate Dynamo checkout.
