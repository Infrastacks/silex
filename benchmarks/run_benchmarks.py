#!/usr/bin/env python3
"""Measure host object builds and run the same workload for each backend."""
from pathlib import Path
from subprocess import check_output, run
from tempfile import TemporaryDirectory
from statistics import median
from time import perf_counter_ns
import json
import os
import platform
import sys

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)
os.environ.pop("SILEX_CACHE_DIR", None)
COMPILER = ROOT / "target/release/silexc"
DYNAMO = Path("benchmarks/dynamo-confidential")


def execute(*args):
    run(args, check=True)


def measure(label, commands, objects):
    start = perf_counter_ns()
    for command in commands:
        execute(*command)
    elapsed = (perf_counter_ns() - start) / 1e6
    total = 0
    for obj in objects:
        stripped = obj.with_suffix(".stripped.o")
        execute("strip", "-x", "-o", stripped, obj)
        total += stripped.stat().st_size
    print(f"{label}: {elapsed:.2f} ms, {total} stripped bytes", flush=True)


def build(profile, sources, out):
    commands = [[COMPILER, "build", "--no-cache", "--" + profile, src, "--emit=obj", "--out", out]
                for src in sources]
    objects = [out / (src.stem + ".o") for src in sources]
    name = "Dynamo" if len(sources) > 1 else sources[0].stem
    measure(f"{profile} {name}",
            commands, objects)
    # The timed Silex paths have no callbacks or allocator imports.
    for obj in objects:
        if obj.stem in ("ringbuf_mmio", "wal_merkle", "framed_codec", "verified_slice_parser", "verified_frame_cursor", "spsc_host_pipeline", "state_root", "padding"):
            symbols = check_output(["nm", "-u", obj], text=True).splitlines()
            for line in symbols:
                symbol = line.split()[-1].lstrip("_")
                if symbol not in {"memcpy", "memmove", "memset", "bzero", "chkstk_darwin"}:
                    raise RuntimeError(f"unexpected import in {obj}: {line}")
    return objects


def verify_parser(out):
    source = Path("benchmarks/systems/verified_slice_parser.sx")
    plain = out / "plain.sx"
    contract = " requires off <= buf.len && HEADER <= buf.len - off ensures result <= buf.len"
    plain.write_text(source.read_text().replace(contract, ""))
    for path, expected in ((plain, 0), (source, 3)):
        execute(COMPILER, "build", "--no-cache", path, "--release", "--emit=llvm-ir", "--out", out)
        ir = (out / (path.stem + ".ll")).read_text()
        # The only unsigned >= comparisons guard the three indexed header reads.
        elided = 3 - ir.count("icmp uge i64")
        if elided != expected:
            raise RuntimeError(f"{path}: expected {expected} elisions, got {elided}")
        print(f"{path.stem}: {elided} of 3 header bounds checks elided", flush=True)


def verify_cursor(out):
    source = Path("benchmarks/systems/verified_frame_cursor.sx")
    plain = out / "plain_cursor.sx"
    plain.write_text("\n".join(line.split(" requires ", 1)[0] + " {" if " requires " in line
                               else line for line in source.read_text().splitlines()))
    for path, expected in ((plain, 0), (source, 4)):
        execute(COMPILER, "build", "--no-cache", path, "--release", "--emit=llvm-ir", "--out", out)
        ir = (out / (path.stem + ".ll")).read_text()
        # The three shift guards are i32. Only the four byte reads use usize.
        elided = 4 - ir.count("icmp uge i64")
        if elided != expected:
            raise RuntimeError(f"{path}: expected {expected} elisions, got {elided}")
        print(f"{path.stem}: {elided} of 4 cursor checks elided", flush=True)


def native_controls(out, target):
    systems = Path("benchmarks/systems")
    cursor = systems / "verified_frame_cursor.sx"
    pipeline = systems / "spsc_host_pipeline.sx"
    if not target.startswith("thumb"):
        execute(COMPILER, "build", "--no-cache", systems / "dma_descriptor_ring.sx", "--release",
                "--freestanding", "--target", target, "--emit=obj,llvm-ir", "--out", out)
    for source in (cursor, pipeline):
        execute(COMPILER, "build", "--no-cache", source, "--release", "--freestanding", "--target", target,
                "--emit=obj,lib", "--out", out)
    # The same stream workload must be rejected when only the target changes.
    stream = Path("benchmarks/wasi_fs/wasi_stream_hash.sx")
    denied = run([COMPILER, "check", "--no-cache", stream, "--target", target], capture_output=True, text=True)
    if not denied.returncode or "E0604" not in denied.stderr:
        raise RuntimeError(f"expected native WASI rejection: {denied}")
    for source, old, new, code in (
        (cursor, "old(self.off) + 4", "old(self.off) + 5", "E0702"),
        (pipeline, "v, Release", "v, Acquire", "E0808"),
        (cursor, "(inout c).advance", "c.advance", "E0112"),
    ):
        text = source.read_text()
        if text.count(old) != 1:
            raise RuntimeError(f"stale mutation: {old}")
        bad = out / "bad.sx"
        bad.write_text(text.replace(old, new))
        result = run([COMPILER, "check", "--no-cache", bad, "--target", target], capture_output=True, text=True)
        if not result.returncode or code not in result.stderr:
            raise RuntimeError(f"expected {code}: {result}")


def verify_layouts(out):
    source = "benchmarks/systems/state_root.sx"
    for triple in ("riscv32imac-unknown-none-elf", "wasm32-unknown-unknown", "wasm32-wasip1"):
        dest = out / triple
        execute(COMPILER, "build", "--no-cache", source, "--release", "--freestanding", "--target", triple,
                "--emit=llvm-ir", "--out", dest)
        ir = (dest / "state_root.ll").read_text()
        snapshot = json.loads(check_output([COMPILER, "inspect", "--json", source,
                                            "--target", triple]))
        entry = next(f for f in snapshot["functions"] if f["name"] == "state_root_word")
        chain = entry["max_call_chain_bytes"]
        llvm_triple = triple.replace("riscv32imac", "riscv32")
        if (snapshot["target"]["triple"] != triple or "p:32:32" not in ir
                or f'target triple = "{llvm_triple}"' not in ir
                or snapshot["target"]["pointer_bytes"] != 4 or not 0 < chain <= 4096):
            raise RuntimeError(f"unexpected layout or stack use for {triple}")
        status = "IR emission & 32-bit layout verified"
        if triple.startswith("riscv32"):
            status += " (ELF32 RISC-V object verified in Linux CI)"
        print(f"release state_root {triple}: {status}, "
              f"32-bit pointers, {chain} bytes max call chain", flush=True)


def phase8(out):
    for name in ("verified_ring_codec", "dma_descriptor_ring", "dma_ring64"):
        source = Path(f"benchmarks/systems/{name}.sx")
        timings = {"miss": [], "hit": []}
        for sample in range(11):
            cache = out / f"{name}-{sample}"
            for state in timings:
                start = perf_counter_ns()
                result = run([COMPILER, "check", source, "--cache-dir", cache, "--stats"],
                             check=True, capture_output=True, text=True)
                timings[state].append((perf_counter_ns() - start) / 1e6)
                if result.stderr != f"cache: {state}\n":
                    raise RuntimeError(f"unexpected cache status: {result}")
        print(f"{name} check median of 11: cold {median(timings['miss']):.2f} ms, "
              f"warm {median(timings['hit']):.2f} ms", flush=True)
        for profile in ("dev", "release"):
            build(profile, [source], out)
        if name == "verified_ring_codec":
            execute(COMPILER, "build", "--no-cache", source, "--release", "--emit=llvm-ir", "--out", out)
            ir = (out / f"{name}.ll").read_text()
            body = ir.split("@frame_checksum(", 1)[1].split("\n}", 1)[0]
            if "icmp uge" in body or not all(op in body for op in ("icmp ult", "load i8", "xor i8")):
                raise RuntimeError("unexpected checksum loop or residual bounds check")
            print("frame_checksum: zero indexed bounds checks", flush=True)
        else:
            for triple in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
                           "riscv32imac-unknown-none-elf"):
                execute(COMPILER, "build", "--no-cache", source, "--release", "--freestanding",
                        "--target", triple, "--emit=llvm-ir", "--out", out)
                ir = (out / f"{name}.ll").read_text()
                if name == "dma_ring64":
                    for op in ("atomicrmw volatile add", "cmpxchg volatile"):
                        if op not in ir:
                            raise RuntimeError(f"{triple} missing {op}")
                for op in ("load atomic volatile", "store atomic volatile",
                           "load volatile i32", "store volatile i32"):
                    if op not in ir:
                        raise RuntimeError(f"{triple} missing {op}")
                print(f"{name} {triple}: volatile header and slot access verified", flush=True)


def benchmark(out):
    print("Release silexc, dev (Cranelift) and release (LLVM -O3), Rust -O. "
          "1,000 warm-up calls, 10,000 timed samples, 1,000 x 64-call batches", flush=True)
    phase8(out)
    verify_layouts(out)
    verify_parser(out)
    verify_cursor(out)
    lib = out / "libreference.rlib"
    obj = out / "reference.o"
    rust = ["rustc", "--edition=2024", "-O", "-Ccodegen-units=1"]
    reference = rust + ["--crate-name=reference", "--crate-type=rlib", DYNAMO / "src/lib.rs"]
    measure("Rust reference", [reference + ["--emit=obj", "-o", obj]], [obj])
    execute(*reference, "-o", lib)
    for profile in ("dev", "release"):
        objects = []
        for name in ("ringbuf_mmio", "wal_merkle", "framed_codec", "verified_slice_parser", "verified_frame_cursor", "spsc_host_pipeline", "state_root"):
            objects += build(profile, [Path(f"benchmarks/systems/{name}.sx")], out)
        objects += build(profile, sorted((DYNAMO / "silex").glob("*.sx")), out)
        runner = out / "latency"
        execute(*rust, "benchmarks/latency.rs", "--extern", f"reference={lib}",
                *[f"-Clink-arg={o}" for o in objects], "-o", runner)
        execute(runner, profile)


if __name__ == "__main__":
    print(platform.platform(), flush=True)
    for binary in (COMPILER, "rustc", "clang"):
        execute(binary, "--version")
    with TemporaryDirectory(dir=ROOT / "target") as directory:
        if len(sys.argv) == 2:
            native_controls(Path(directory), sys.argv[1])
        else:
            benchmark(Path(directory))
