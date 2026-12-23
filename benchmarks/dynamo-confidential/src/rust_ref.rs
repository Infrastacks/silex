// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// Adapted by Infrastacks, LLC. for Silex v1.0.0 benchmarks.
//! Idiomatic Rust reference implementations mirroring Dynamo's
//! `lib/frontend/llm/src/confidential/` modules for parity testing and
//! head-to-head allocation / latency benchmarking.

use crate::crypto::{ct_eq_bytes, sha256, verify_p384_raw};
use crate::ffi::JitterState;

// ---------------------------------------------------------------------------
// Constants: padding.rs
// ---------------------------------------------------------------------------

pub const HPKE_MIN_BUCKET_BYTES: usize = 64;
pub const HPKE_MAX_BUCKET_BYTES: usize = 65_536;
pub const HPKE_MAX_JITTER_MS: u64 = 250;

// ---------------------------------------------------------------------------
// Constants: enclave_guardrail.rs
// ---------------------------------------------------------------------------

pub const ROUTE_CHAT_COMPLETIONS: u8 = 0;
pub const ROUTE_COMPLETIONS: u8 = 1;
pub const ROUTE_EMBEDDINGS: u8 = 2;
pub const ROUTE_MESSAGES: u8 = 3;
pub const ROUTE_RESPONSES: u8 = 4;
pub const ROUTE_UNKNOWN: u8 = 255;

pub const MIME_PNG: u8 = 0;
pub const MIME_JPEG: u8 = 1;
pub const MIME_GIF: u8 = 2;
pub const MIME_WEBP: u8 = 3;
pub const MIME_WAV: u8 = 4;
pub const MIME_MPEG: u8 = 5;
pub const MIME_OGG: u8 = 6;
pub const MIME_WEBM: u8 = 7;

pub const MAX_MEDIA_PART_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_MEDIA_TOTAL_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_MEDIA_PARTS: usize = 8;

pub const VERDICT_ALLOW: u8 = 0;
pub const VERDICT_BLOCK: u8 = 1;
pub const VERDICT_ERROR_FAIL_CLOSED: u8 = 2;

// ---------------------------------------------------------------------------
// Constants: receipts.rs (NIST P-256 / secp256r1 curve order)
// ---------------------------------------------------------------------------

pub const P256_N: [u64; 4] = [
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0xBCE6_FAAD_A717_9E84,
    0xF3B9_CAC2_FC63_2551,
];

pub const P256_HALF_N: [u64; 4] = [
    0x7FFF_FFFF_8000_0000,
    0x7FFF_FFFF_FFFF_FFFF,
    0xDE73_7D56_D38B_CF42,
    0x79DC_E561_7E31_92A8,
];

pub const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;
pub const REQUEST_ID_HASH_DOMAIN: &[u8] = b"infrastacks-request-id-v1\n";

// ---------------------------------------------------------------------------
// Constants: peer_attestation.rs (AMD SEV-SNP 0x4a0 = 1184-byte report)
// ---------------------------------------------------------------------------

pub const MAX_PEER_ID_LEN: usize = 128;
pub const SNP_REPORT_LEN: usize = 0x4a0;

// ---------------------------------------------------------------------------
// padding.rs reference
// ---------------------------------------------------------------------------

pub fn padding_is_valid_bucket(value: usize, min_val: usize, max_val: usize) -> bool {
    value >= min_val && value <= max_val && value.is_power_of_two()
}

fn canonical_decimal(raw: &str, allow_zero: bool) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return None;
    }
    if bytes == b"0" {
        return if allow_zero { Some(0) } else { None };
    }
    if bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    raw.parse::<u64>().ok()
}

/// Idiomatic Rust header parser (mirrors Dynamo's `String`/`Vec` splitting).
/// Parses exact `req=<n>;res=<n>;jitter=<n>`.
pub fn padding_parse_header(raw: &[u8]) -> Option<(usize, usize, u64)> {
    let text = std::str::from_utf8(raw).ok()?;
    let parts: Vec<&str> = text.split(';').collect();
    if parts.len() != 3 {
        return None;
    }
    let req_s = parts[0].strip_prefix("req=")?;
    let res_s = parts[1].strip_prefix("res=")?;
    let jit_s = parts[2].strip_prefix("jitter=")?;
    let req = usize::try_from(canonical_decimal(req_s, false)?).ok()?;
    let res = usize::try_from(canonical_decimal(res_s, true)?).ok()?;
    let jitter = canonical_decimal(jit_s, true)?;
    if !padding_is_valid_bucket(req, HPKE_MIN_BUCKET_BYTES, HPKE_MAX_BUCKET_BYTES) {
        return None;
    }
    if res != 0 && !padding_is_valid_bucket(res, HPKE_MIN_BUCKET_BYTES, HPKE_MAX_BUCKET_BYTES) {
        return None;
    }
    if jitter > HPKE_MAX_JITTER_MS || (res == 0 && jitter != 0) {
        return None;
    }
    Some((req, res, jitter))
}

pub fn padding_jitter_next_delay(state: &mut JitterState, raw_rand: u64) -> u64 {
    let max_ms = state.max_jitter_ms.min(HPKE_MAX_JITTER_MS);
    if max_ms == 0 || state.remaining_ms == 0 {
        return 0;
    }
    let span = max_ms + 1;
    let chosen = raw_rand % span;
    let delay = chosen.min(state.remaining_ms);
    state.remaining_ms -= delay;
    delay
}

pub fn padding_verify_frame(
    padded: &[u8],
    bucket: usize,
    pad_start: usize,
    pad_len: usize,
) -> u32 {
    if !padding_is_valid_bucket(bucket, HPKE_MIN_BUCKET_BYTES, HPKE_MAX_BUCKET_BYTES) {
        return 1;
    }
    if padded.is_empty() || !padded.len().is_multiple_of(bucket) {
        return 2;
    }
    if pad_len >= bucket || pad_start > padded.len() || (padded.len() - pad_start) < pad_len {
        return 3;
    }
    let mut bad: u8 = 0;
    for &b in &padded[pad_start..pad_start + pad_len] {
        bad |= b ^ b'0';
    }
    if bad != 0 { 4 } else { 0 }
}

// ---------------------------------------------------------------------------
// enclave_guardrail.rs reference
// ---------------------------------------------------------------------------

pub fn guardrail_route_from_path(path: &[u8]) -> u8 {
    match path {
        b"/v1/chat/completions" => ROUTE_CHAT_COMPLETIONS,
        b"/v1/completions" => ROUTE_COMPLETIONS,
        b"/v1/embeddings" => ROUTE_EMBEDDINGS,
        b"/v1/messages" => ROUTE_MESSAGES,
        b"/v1/responses" => ROUTE_RESPONSES,
        _ => ROUTE_UNKNOWN,
    }
}

pub fn guardrail_route_evaluates_output(route: u8) -> bool {
    matches!(
        route,
        ROUTE_CHAT_COMPLETIONS | ROUTE_COMPLETIONS | ROUTE_MESSAGES | ROUTE_RESPONSES
    )
}

pub fn guardrail_validate_media_magic(mime_code: u8, data: &[u8]) -> bool {
    match mime_code {
        MIME_PNG => data.len() >= 8 && data[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        MIME_JPEG => data.len() >= 3 && data[..3] == [0xFF, 0xD8, 0xFF],
        MIME_GIF => data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a"),
        MIME_WEBP => data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP",
        MIME_WAV => data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE",
        MIME_MPEG => {
            (data.len() >= 3 && &data[..3] == b"ID3")
                || (data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0)
        }
        MIME_OGG => data.len() >= 4 && &data[..4] == b"OggS",
        MIME_WEBM => data.len() >= 4 && data[..4] == [0x1A, 0x45, 0xDF, 0xA3],
        _ => false,
    }
}

pub fn guardrail_check_media_budget(
    b64_len: usize,
    decoded_len: usize,
    total_bytes: &mut usize,
    parts_count: &mut usize,
) -> u32 {
    if *parts_count >= MAX_MEDIA_PARTS {
        return 1;
    }
    if b64_len > MAX_MEDIA_PART_BYTES.div_ceil(3) * 4 {
        return 2;
    }
    if decoded_len > MAX_MEDIA_PART_BYTES {
        return 3;
    }
    if *total_bytes > MAX_MEDIA_TOTAL_BYTES || decoded_len > MAX_MEDIA_TOTAL_BYTES - *total_bytes {
        return 4;
    }
    *total_bytes += decoded_len;
    *parts_count += 1;
    0
}

pub fn guardrail_hash_media(data: &[u8], digest: &mut [u8]) -> u32 {
    if digest.len() != 32 {
        return 1;
    }
    let h = sha256(data);
    digest.copy_from_slice(&h);
    0
}

pub fn guardrail_parse_verdict(verdict: &[u8]) -> u8 {
    match verdict {
        b"allow" => VERDICT_ALLOW,
        b"block" => VERDICT_BLOCK,
        _ => VERDICT_ERROR_FAIL_CLOSED,
    }
}

// ---------------------------------------------------------------------------
// receipts.rs reference (NIST P-256)
// ---------------------------------------------------------------------------

#[inline]
fn read_be_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

#[inline]
fn write_be_u64(buf: &mut [u8], offset: usize, val: u64) {
    buf[offset..offset + 8].copy_from_slice(&val.to_be_bytes());
}

#[inline]
fn sub_be4(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow: u64 = 0;
    for i in (0..4).rev() {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 || b2);
    }
    out
}

pub fn receipt_is_canonical_low_s(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let r = [
        read_be_u64(sig, 0),
        read_be_u64(sig, 8),
        read_be_u64(sig, 16),
        read_be_u64(sig, 24),
    ];
    let s = [
        read_be_u64(sig, 32),
        read_be_u64(sig, 40),
        read_be_u64(sig, 48),
        read_be_u64(sig, 56),
    ];
    r != [0u64; 4] && r < P256_N && s != [0u64; 4] && s <= P256_HALF_N
}

pub fn receipt_normalize_low_s(sig: &mut [u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let r = [
        read_be_u64(sig, 0),
        read_be_u64(sig, 8),
        read_be_u64(sig, 16),
        read_be_u64(sig, 24),
    ];
    let s = [
        read_be_u64(sig, 32),
        read_be_u64(sig, 40),
        read_be_u64(sig, 48),
        read_be_u64(sig, 56),
    ];
    if r == [0u64; 4] || r >= P256_N || s == [0u64; 4] || s >= P256_N {
        return false;
    }
    if s > P256_HALF_N {
        let low = sub_be4(P256_N, s);
        write_be_u64(sig, 32, low[0]);
        write_be_u64(sig, 40, low[1]);
        write_be_u64(sig, 48, low[2]);
        write_be_u64(sig, 56, low[3]);
    }
    true
}

pub fn receipt_check_payload_invariants(
    verdict: u8,
    has_manifest: bool,
    input_tokens: u64,
    output_tokens: u64,
    timestamp_ms: u64,
    is_hybrid: bool,
    has_pq_key: bool,
) -> u32 {
    if verdict > 4 {
        return 1;
    }
    if (verdict == 4) != !has_manifest {
        return 2;
    }
    if input_tokens > MAX_SAFE_INTEGER || output_tokens > MAX_SAFE_INTEGER {
        return 3;
    }
    if timestamp_ms == 0 || timestamp_ms > MAX_SAFE_INTEGER {
        return 4;
    }
    if is_hybrid != has_pq_key {
        return 5;
    }
    0
}

/// Idiomatic Rust domain-separated SHA-256 + hex encoding mirroring Dynamo's
/// `compute_request_id_hash` (`Vec` + `format!` allocations).
pub fn receipt_hash_request_id(req: &[u8], hex_out: &mut [u8]) -> u32 {
    if hex_out.len() != 64 || req.len() > 4096 - REQUEST_ID_HASH_DOMAIN.len() {
        return 1;
    }
    let mut buf = Vec::with_capacity(REQUEST_ID_HASH_DOMAIN.len() + req.len());
    buf.extend_from_slice(REQUEST_ID_HASH_DOMAIN);
    buf.extend_from_slice(req);
    let digest = sha256(&buf);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex_out.copy_from_slice(hex.as_bytes());
    0
}

// ---------------------------------------------------------------------------
// peer_attestation.rs reference (AMD SEV-SNP 1184-byte report)
// ---------------------------------------------------------------------------

pub fn peer_validate_id(peer: &[u8]) -> u8 {
    if peer.is_empty() || peer.len() > MAX_PEER_ID_LEN {
        return 1;
    }
    if peer[0] == b' ' || peer[peer.len() - 1] == b' ' {
        return 1;
    }
    for &b in peer {
        if !(0x20..=0x7e).contains(&b) {
            return 1;
        }
    }
    0
}

pub fn peer_record_expired(
    now_ms: u64,
    expires_at_ms: u64,
    now_mono_ms: u64,
    expires_at_mono_ms: u64,
) -> bool {
    now_ms >= expires_at_ms || now_mono_ms >= expires_at_mono_ms
}

pub fn peer_check_policy(
    hardware_mode: bool,
    require_blackwell: bool,
    is_blackwell: bool,
    require_fips: bool,
    is_fips: bool,
) -> u8 {
    if !hardware_mode {
        return 1;
    }
    if require_blackwell && !is_blackwell {
        return 2;
    }
    if require_fips && !is_fips {
        return 3;
    }
    0
}

pub fn peer_verify_snp_report(
    report: &[u8],
    allowed_measurements: &[u8],
    vcek_pubkey: &[u8],
    report_data_out: &mut [u8],
) -> u8 {
    if report.len() != SNP_REPORT_LEN || report_data_out.len() != 64 {
        return 1;
    }
    let version = u32::from_le_bytes(report[0..4].try_into().unwrap());
    if version != 2 && version != 3 {
        return 2;
    }
    let vmpl = u32::from_le_bytes(report[0x30..0x34].try_into().unwrap());
    if vmpl != 0 {
        return 3;
    }
    let policy = u64::from_le_bytes(report[0x08..0x10].try_into().unwrap());
    if (policy & ((1u64 << 18) | (1u64 << 19))) != 0 {
        return 4;
    }
    let algorithm = u32::from_le_bytes(report[0x34..0x38].try_into().unwrap());
    if algorithm != 1 {
        return 5;
    }
    if report[0x2d0..0x2e8].iter().any(|&b| b != 0)
        || report[0x318..0x330].iter().any(|&b| b != 0)
    {
        return 6;
    }
    let mut sig = [0u8; 96];
    for i in 0..48 {
        sig[i] = report[0x2a0 + (47 - i)];
        sig[48 + i] = report[0x2e8 + (47 - i)];
    }
    if !verify_p384_raw(vcek_pubkey, &report[0..0x2a0], &sig) {
        return 7;
    }
    if allowed_measurements.is_empty() || !allowed_measurements.len().is_multiple_of(48) {
        return 8;
    }
    let report_meas = &report[0x90..0xc0];
    let mut matched = false;
    for chunk in allowed_measurements.as_chunks::<48>().0 {
        matched |= ct_eq_bytes(report_meas, chunk);
    }
    if !matched {
        return 9;
    }
    report_data_out.copy_from_slice(&report[0x50..0x90]);
    0
}
