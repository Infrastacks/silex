// Native benchmark driver. The Silex C ABI flattens slices to (pointer, length).
use reference::alloc_counter::{CountingAllocator, measure_allocs};
use reference::{ffi, rust_ref};
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

unsafe extern "C" {
    fn verified_frame_cursor(data: *const u8, len: usize) -> u32;
    fn spsc_host_pipeline(status: *mut u8, len: usize, sample: u32) -> u32;
    fn verified_slice_parser(data: *const u8, len: usize, off: usize) -> usize;
    fn framed_codec(data: *const u8, len: usize) -> u64;
    fn verify_frame(data: *const u8, len: usize) -> u8;
    fn state_root_word(seed: u32, round: u32, idx: u32) -> u64;
    fn ring_sample(sample: u32) -> u64;
    fn sensor_register(base: u64, len: u64, value: u32) -> u32;
    fn verify_tree(header: *const u8, hlen: usize, data: *const u8, len: usize, block: u32) -> u8;
}

fn measure<T: Eq + std::fmt::Debug>(name: &str, expected: T, mut op: impl FnMut() -> T) {
    for _ in 0..1000 {
        assert_eq!(op(), expected);
    }
    let mut samples = [0u128; 10000];
    let (_, stats) = measure_allocs(|| {
        for sample in &mut samples {
            let start = Instant::now();
            let value = black_box(op());
            *sample = start.elapsed().as_nanos();
            assert_eq!(value, expected);
        }
    });
    samples.sort_unstable();
    println!(
        "{name}: p50 {} ns, p99 {} ns, {} allocations / {} calls",
        samples[4999],
        samples[9899],
        stats.allocs,
        samples.len()
    );
    // A single fast operation can finish within one tick on Arm hosts.
    let mut batches = [0u128; 1000];
    for sample in &mut batches {
        let start = Instant::now();
        for _ in 0..64 {
            black_box(op());
        }
        *sample = start.elapsed().as_nanos();
    }
    batches.sort_unstable();
    println!(
        "  64-call batches, ns/call: p50 {:.2}, p99 {:.2}",
        batches[499] as f64 / 64.0,
        batches[989] as f64 / 64.0
    );
    if name != "Rust" {
        assert_eq!(stats.allocs, 0);
    }
}

fn main() {
    let mut window = 0u64;
    // SAFETY: the aligned register window stays live for each synchronous call.
    measure("ring + MMIO", (42, 123), || unsafe {
        (
            ring_sample(black_box(9)),
            sensor_register((&raw mut window) as u64, 8, 123),
        )
    });
    let header = [
        87u8, 65, 76, 49, 7, 0, 0, 0, 0xd3, 0xe8, 0x1f, 0x19, 0x8d, 0x6b, 0xd3, 0x78, 0x2d, 0x19,
        0x41, 0x17, 0x2c, 0x89, 0xe4, 0x97, 0x21, 0xd8, 0xf5, 0xe3, 0x3c, 0xc7, 0x09, 0xd4, 0xf6,
        0xba, 0x3f, 0x54, 0xb9, 0xe3, 0x5f, 0x82,
    ];
    let data: [u8; 32] = std::array::from_fn(|i| i as u8);
    // SAFETY: both immutable arrays cover the exact lengths passed to the verifier.
    measure("WAL", 1, || unsafe {
        verify_tree(header.as_ptr(), header.len(), data.as_ptr(), data.len(), 7)
    });
    // SHA-256 reference vectors for [32] || data and LE32(seed) || LE32(round).
    let tag: [u8; 32] = [
        35, 111, 185, 151, 7, 195, 191, 66, 3, 137, 22, 190, 98, 49, 112, 132, 14, 8, 97, 148, 137,
        10, 247, 213, 73, 136, 0, 23, 237, 23, 182, 13,
    ];
    let mut frame = [0u8; 65];
    frame[0] = 32;
    frame[1..33].copy_from_slice(&data);
    frame[33..].copy_from_slice(&tag);
    // SAFETY: each call borrows a live array with its exact length.
    let verify = |bytes: &[u8]| unsafe { verify_frame(bytes.as_ptr(), bytes.len()) };
    assert_eq!(verify(&frame), 1);
    assert_eq!(verify(&frame[..64]), 0);
    for index in [0, 1, 64] {
        frame[index] ^= 1;
        assert_eq!(verify(&frame), 0);
        frame[index] ^= 1;
    }
    // The frame size distinguishes zero and 256 when the length byte is zero.
    // Use a matching Rust tag even for the oversized frame.
    let payload: [u8; 257] = std::array::from_fn(|i| i as u8);
    let mut boundary = [0u8; 290];
    for len in [0, 255, 256, 257] {
        boundary[0] = len as u8;
        boundary[1..1 + len].copy_from_slice(&payload[..len]);
        let digest = reference::crypto::sha256(&boundary[..1 + len]);
        boundary[1 + len..33 + len].copy_from_slice(&digest);
        let valid = len <= 256;
        assert_eq!(verify(&boundary[..33 + len]), u8::from(valid));
        let expected = if valid {
            u64::from_le_bytes(digest[..8].try_into().unwrap())
        } else {
            0
        };
        // SAFETY: len never exceeds the live payload array.
        assert_eq!(unsafe { framed_codec(payload.as_ptr(), len) }, expected);
    }
    measure(
        "framed_codec",
        u64::from_le_bytes(tag[..8].try_into().unwrap()),
        || unsafe { framed_codec(data.as_ptr(), data.len()) },
    );
    // SAFETY: the slice is live throughout the call. The export validates off.
    let parse = |b: &[u8], off| unsafe { verified_slice_parser(b.as_ptr(), b.len(), off) };
    let mut tlv = [0u8; 260];
    tlv[..4].copy_from_slice(&[0, 7, 1, 0]);
    assert_eq!(parse(&tlv, 0), 0);
    assert_eq!(parse(&tlv[..259], 1), 0);
    assert_eq!(parse(&tlv[..3], 1), 0);
    assert_eq!(parse(&tlv, usize::MAX), 0);
    assert_eq!(parse(&[1, 0, 0], 0), 3);
    measure("verified_slice_parser", tlv.len(), || {
        parse(black_box(&tlv), 1)
    });
    let frame = [0u8, 0, 0, 0, 1, 2, 3, 4];
    // SAFETY: the input and aligned status word stay live for the complete call.
    measure("verified_frame_cursor", 0x01020304, || unsafe {
        verified_frame_cursor(black_box(frame.as_ptr()), frame.len())
    });
    let mut status = 0u32;
    measure("spsc_host_pipeline", (73, 73), || unsafe {
        let result = spsc_host_pipeline((&raw mut status).cast(), 4, black_box(73));
        (result, status)
    });
    let root: [u8; 32] = [
        222, 255, 152, 72, 190, 185, 15, 100, 231, 142, 180, 243, 36, 198, 237, 57, 219, 229, 34,
        126, 54, 197, 32, 215, 158, 135, 81, 118, 97, 0, 0, 128,
    ];
    // The scalar ABI returns one word per transition. Check all four before timing word zero.
    let word = |i| unsafe { state_root_word(0x12345678, 7, i) };
    for (i, expected) in root.chunks_exact(8).enumerate() {
        assert_eq!(word(i as u32).to_le_bytes(), expected);
    }
    measure(
        "state_root",
        u64::from_le_bytes(root[..8].try_into().unwrap()),
        || word(0),
    );
    let raw = b"req=1024;res=2048;jitter=50";
    let expected = Some((1024, 2048, 50));
    measure("padding", expected, || {
        ffi::parse_padding_header(black_box(raw))
    });
    if std::env::args().nth(1).as_deref() == Some("release") {
        measure("Rust", expected, || {
            rust_ref::padding_parse_header(black_box(raw))
        });
    }
}
