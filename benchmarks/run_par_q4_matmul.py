"""Benchmark Silex v2.7.0 MmapRo + par_for_chunks Q4_0 matmul vs Clang -O3 and Rust -O3."""

import os
from pathlib import Path
import statistics
import struct
import subprocess
import tempfile

from run_v2_2_benchmarks import ROOT, SILEXC, run

ROWS = 256
COLS = 1024
BLOCKS = 64
K = BLOCKS * 16
PACKED_ROW = BLOCKS * 8
CHUNK_ROWS = 4
OPS_PER_ITER = 2 * ROWS * COLS * K

C_SRC = r"""
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { ROWS = 256, COLS = 1024, K = 1024, PACKED_ROW = 512, CHUNK_ROWS = 4, NUM_CHUNKS = ROWS / CHUNK_ROWS };

struct state {
    const int8_t *a;
    const uint8_t *w;
    int32_t *out;
    _Atomic size_t next_chunk;
};

static void work_loop(struct state *st) {
    for (;;) {
        size_t chunk = atomic_fetch_add_explicit(&st->next_chunk, 1, memory_order_relaxed);
        if (chunk >= NUM_CHUNKS) break;
        size_t row_base = chunk * CHUNK_ROWS;
        for (size_t r = 0; r < CHUNK_ROWS; ++r) {
            size_t i = row_base + r;
            const int8_t *a_row = st->a + i * K;
            int32_t *out_row = st->out + i * COLS;
            for (size_t j = 0; j < COLS; ++j) {
                const uint8_t *w_row = st->w + j * PACKED_ROW;
                uint32_t acc = 0;
                for (size_t p = 0; p < PACKED_ROW; ++p) {
                    uint8_t b = w_row[p];
                    acc += (uint32_t)((int32_t)a_row[2 * p] * ((int32_t)(b & 15) - 8));
                    acc += (uint32_t)((int32_t)a_row[2 * p + 1] * ((int32_t)(b >> 4) - 8));
                }
                out_row[j] = (int32_t)acc;
            }
        }
    }
}

static void *worker_entry(void *arg) {
    work_loop((struct state *)arg);
    return NULL;
}

static void run_par(struct state *st, size_t threads) {
    atomic_store_explicit(&st->next_chunk, 0, memory_order_relaxed);
    pthread_t tids[64];
    size_t extra = threads > 1 ? threads - 1 : 0;
    for (size_t i = 0; i < extra; ++i) {
        if (pthread_create(&tids[i], NULL, worker_entry, st) != 0) _exit(10);
    }
    work_loop(st);
    for (size_t i = 0; i < extra; ++i) {
        if (pthread_join(tids[i], NULL) != 0) _exit(11);
    }
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv) {
    size_t threads = argc > 1 ? (size_t)strtoull(argv[1], NULL, 10) : 1;
    size_t iters = argc > 2 ? (size_t)strtoull(argv[2], NULL, 10) : 1;
    int fd = open("weights.q4", O_RDONLY);
    if (fd < 0) return 2;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size != COLS * PACKED_ROW) return 3;
    uint8_t *w = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (w == MAP_FAILED) return 4;
    static int8_t a[ROWS * K];
    static int32_t out[ROWS * COLS];
    for (size_t i = 0; i < ROWS * K; ++i) {
        a[i] = (int8_t)(uint8_t)((i * 37 + i / 13) & 255);
    }
    struct state s = { a, w, out, 0 };
    run_par(&s, threads);
    uint64_t t0 = now_ns();
    for (size_t it = 0; it < iters; ++it) {
        run_par(&s, threads);
    }
    uint64_t t1 = now_ns();
    munmap(w, (size_t)st.st_size);
    uint32_t checksum = 2166136261u;
    for (size_t i = 0; i < ROWS * COLS; ++i) {
        checksum = (checksum ^ (uint32_t)out[i]) * 16777619u;
    }
    uint64_t report[2] = { (uint64_t)checksum, t1 - t0 };
    if (write(1, report, sizeof(report)) != (ssize_t)sizeof(report)) return 5;
    return 0;
}
"""

RUST_SRC = r"""
use std::env;
use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const ROWS: usize = 256;
const COLS: usize = 1024;
const K: usize = 1024;
const PACKED_ROW: usize = 512;
const CHUNK_ROWS: usize = 4;

fn run_par(a: &[i8], w: &[u8], out: &mut [i32], threads: usize) {
    let chunks_per_thread = (ROWS / CHUNK_ROWS).div_ceil(threads);
    let _ = chunks_per_thread;
    let next = AtomicUsize::new(0);
    let total_chunks = ROWS / CHUNK_ROWS;
    // Partition out into disjoint mutable chunks per thread via std::thread::scope.
    let mut slices: Vec<(usize, &mut [i32])> = out
        .chunks_mut(CHUNK_ROWS * COLS)
        .enumerate()
        .collect();
    let per = slices.len().div_ceil(threads);
    std::thread::scope(|s| {
        for group in slices.chunks_mut(per) {
            let next_ref = &next;
            s.spawn(move || {
                let _ = next_ref.load(Ordering::Relaxed);
                for (chunk_idx, out_chunk) in group.iter_mut() {
                    let row_base = *chunk_idx * CHUNK_ROWS;
                    for r in 0..CHUNK_ROWS {
                        let row_idx = row_base + r;
                        let a_row = &a[row_idx * K..(row_idx + 1) * K];
                        let out_row = &mut out_chunk[r * COLS..(r + 1) * COLS];
                        for j in 0..COLS {
                            let w_row = &w[j * PACKED_ROW..(j + 1) * PACKED_ROW];
                            let mut acc = 0i32;
                            for p in 0..PACKED_ROW {
                                let b = w_row[p];
                                acc = acc.wrapping_add(
                                    i32::from(a_row[2 * p]) * (i32::from(b & 15) - 8),
                                );
                                acc = acc.wrapping_add(
                                    i32::from(a_row[2 * p + 1]) * (i32::from(b >> 4) - 8),
                                );
                            }
                            out_row[j] = acc;
                        }
                    }
                }
            });
        }
    });
    let _ = total_chunks;
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let threads: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let iters: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    let w = fs::read("weights.q4").expect("weights.q4");
    assert_eq!(w.len(), COLS * PACKED_ROW);
    let a: Vec<i8> = (0..ROWS * K)
        .map(|i| (((i * 37 + i / 13) & 255) as u8) as i8)
        .collect();
    let mut out = vec![0i32; ROWS * COLS];
    run_par(&a, &w, &mut out, threads);
    let t0 = Instant::now();
    for _ in 0..iters {
        run_par(&a, &w, &mut out, threads);
    }
    let elapsed_ns = t0.elapsed().as_nanos() as u64;
    let mut checksum = 2166136261u32;
    for &v in &out {
        checksum = (checksum ^ (v as u32)).wrapping_mul(16777619u32);
    }
    let mut report = [0u8; 16];
    report[0..8].copy_from_slice(&(checksum as u64).to_le_bytes());
    report[8..16].copy_from_slice(&elapsed_ns.to_le_bytes());
    std::io::stdout().write_all(&report).unwrap();
}
"""


def run_bin(binary, threads, iters, cwd):
    out = subprocess.run(
        [str(binary), str(threads), str(iters)],
        cwd=cwd,
        input=b"",
        capture_output=True,
    )
    if out.returncode != 0:
        raise RuntimeError(
            f"{binary} failed rc={out.returncode} stdout={out.stdout!r} stderr={out.stderr.decode(errors='replace')!r}"
        )
    if len(out.stdout) != 16:
        raise RuntimeError(f"unexpected output from {binary}: {out.stdout!r} stderr={out.stderr!r}")
    checksum, elapsed_ns = struct.unpack("<QQ", out.stdout)
    return checksum, elapsed_ns


def main():
    compiler = str(Path(os.environ.get("SILEXC", str(SILEXC))).resolve())
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        td = Path(tmp).resolve()
        weights = bytes(((i * 71 + i // 7) & 255) for i in range(COLS * PACKED_ROW))
        (td / "weights.q4").write_bytes(weights)

        src = (ROOT / "benchmarks/par_q4_matmul/par_q4_matmul.sx").read_text()
        (td / "par_q4_matmul.sx").write_text(src)
        (td / "silex.toml").write_text(
            f'[package]\nname = "par_q4_matmul"\nversion = "0.1.0"\n\n'
            f'[policy]\ncapabilities = ["Sandbox", "Thread", "Clock", "Stdio", "Args", '
            f'"Fs[ReadOnly, Root(\\"{td}\\")]"]\n\n'
            f'[policy_aliases]\nweights = "{td}"\n'
        )

        env = os.environ.copy()
        env["SILEX_CACHE_DIR"] = ""

        # Build Silex release and dev executables
        for mode in ("release", "dev"):
            subprocess.run(
                [
                    compiler,
                    "build",
                    str(td),
                    "--no-cache",
                    f"--{mode}",
                    "--emit=exe",
                    "--out",
                    str(td / mode),
                ],
                cwd=td,
                env=env,
                check=True,
            )

        silex_rel = td / "release" / "par_q4_matmul"
        silex_dev = td / "dev" / "par_q4_matmul"

        # Build Clang -O3 -pthread and Rust -C opt-level=3 baselines
        (td / "ref.c").write_text(C_SRC)
        (td / "ref.rs").write_text(RUST_SRC)
        run(["clang", "-O3", "-pthread", "ref.c", "-o", "clang_par"], cwd=td)
        run(["rustc", "--edition=2024", "-C", "opt-level=3", "ref.rs", "-o", "rust_par"], cwd=td)
        clang_bin = td / "clang_par"
        rust_bin = td / "rust_par"

        print(f"Parallel MmapRo Q4_0 matmul {ROWS}x{COLS}, K={K} ({OPS_PER_ITER/1e6:.2f} M ops/iter)")
        print(f"silex --release binary: {silex_rel.stat().st_size} B (confined Sandbox + MmapRo + par_for_chunks)")

        # Verify bit-exact parity on Silex --dev (1 & 4 threads)
        ref_chk, _ = run_bin(clang_bin, 1, 1, td)
        for th in (1, 4):
            chk, ns = run_bin(silex_dev, th, 1, td)
            if chk != ref_chk:
                raise ValueError(f"Silex --dev ({th}T) checksum mismatch: {chk:#x} != {ref_chk:#x}")
            print(f"silex --dev  {th}T parity OK ({OPS_PER_ITER / ns:.2f} GOPS)")

        print("\n| Threads | Silex v2.7 --release (GOPS) | Speedup | Clang -O3 -pthread (GOPS) | Rust -O3 (GOPS) |")
        print("|---:|---:|---:|---:|---:|")
        silex_1t = None
        for th in (1, 2, 4, 8):
            iters = 15 if th <= 2 else 30
            silex_samples, clang_samples, rust_samples = [], [], []
            for _ in range(5):
                chk, ns = run_bin(silex_rel, th, iters, td)
                if chk != ref_chk:
                    raise ValueError(f"Silex --release ({th}T) checksum mismatch: {chk:#x} != {ref_chk:#x}")
                silex_samples.append(OPS_PER_ITER * iters / ns)

                chk, ns = run_bin(clang_bin, th, iters, td)
                if chk != ref_chk:
                    raise ValueError(f"Clang ({th}T) checksum mismatch: {chk:#x} != {ref_chk:#x}")
                clang_samples.append(OPS_PER_ITER * iters / ns)

                chk, ns = run_bin(rust_bin, th, iters, td)
                if chk != ref_chk:
                    raise ValueError(f"Rust ({th}T) checksum mismatch: {chk:#x} != {ref_chk:#x}")
                rust_samples.append(OPS_PER_ITER * iters / ns)

            s_med = statistics.median(silex_samples)
            c_med = statistics.median(clang_samples)
            r_med = statistics.median(rust_samples)
            if silex_1t is None:
                silex_1t = s_med
            print(f"| {th} | **{s_med:.2f}** | {s_med / silex_1t:.2f}× | {c_med:.2f} | {r_med:.2f} |")


if __name__ == "__main__":
    main()
