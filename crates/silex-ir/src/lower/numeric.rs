//! Numeric intrinsics. Vector values live in ordinary, space-tagged aggregate
//! slots. Only the straight-line operations between slots use vector SSA.
#![allow(clippy::many_single_char_names, clippy::similar_names)] // SSA operands follow the formulae.
use super::{Builder, Cx, I8, I32, I64, IrInst, Layout, TrapReason, Type, Value};
use Type::{F32, F64, V4F32, V4I32, V8F16, V8F32, V16I8};
#[allow(clippy::enum_glob_use)] // All numeric operations are matched below.
use silex_typeck::intrinsics::Numeric::{self, *};

impl Builder<'_> {
    fn cv(&mut self, op: &'static str, t: Type, x: Value) -> Value {
        self.one(t, IrInst::Cast(op, x))
    }
    fn single(&mut self, x: f32) -> Value {
        let n = self.iconst(I32, i64::from(x.to_bits()));
        self.cv("bitcast", F32, n)
    }
    fn canonical(&mut self, x: Value) -> Value {
        let nan = self.icmp("une", x, x);
        let (ty, n) = if x.ty == F32 {
            (I32, 0x7fc0_0000)
        } else {
            (I64, 0x7ff8_0000_0000_0000)
        };
        let bits = self.cv("bitcast", ty, x);
        let quiet = self.iconst(ty, n);
        self.select(nan, quiet, bits)
    }
    fn widen_half(&mut self, h: Value) -> Value {
        let u = self.cv("zext", I32, h);
        if h.ty == Type::Bf16 {
            let bits = self.imm("shl", u, 16);
            return self.cv("bitcast", F32, bits);
        }
        let sign = self.imm("and", u, 0x8000);
        let sign = self.imm("shl", sign, 16);
        let mag = self.imm("and", u, 0x7fff);
        let sub = self.icmp_imm("ult", mag, 1024);
        let special = self.icmp_imm("uge", mag, 0x7c00);
        let shifted = self.imm("shl", mag, 13);
        let normal = self.imm("add", shifted, 112 << 23);
        let inf = self.imm("or", shifted, 0x7f80_0000);
        let large = self.select(special, inf, normal);
        // Subnormal significands are integer multiples of 2^-24.
        let m = self.cv("uitofp", F32, mag);
        let scale = self.single(16_777_216.0);
        let small = self.binary("fdiv", m, scale);
        let small = self.cv("bitcast", I32, small);
        let abs = self.select(sub, small, large);
        let bits = self.binary("or", abs, sign);
        self.cv("bitcast", F32, bits)
    }
    fn narrow_half(&mut self, x: Value, t: Type) -> Value {
        let bits = self.canonical(x);
        if t == Type::Bf16 {
            let hi = self.imm("lshr", bits, 16);
            let odd = self.imm("and", hi, 1);
            let rounded = self.imm("add", bits, 0x7fff);
            let rounded = self.binary("add", rounded, odd);
            let hi = self.imm("lshr", rounded, 16);
            return self.cv("trunc", t, hi);
        }
        let mag = self.imm("and", bits, 0x7fff_ffff);
        let sign = self.imm("lshr", bits, 16);
        let sign = self.imm("and", sign, 0x8000);
        let nan = self.icmp_imm("ugt", mag, 0x7f80_0000);
        let overflow = self.icmp_imm("uge", mag, 0x4780_0000);
        let tiny = self.icmp_imm("ult", mag, 0x3880_0000);
        // Adding 0.5 rounds the mantissa to units of 2^-24, ties to even.
        let abs = self.cv("bitcast", F32, mag);
        let bias = self.single(0.5);
        let sum = self.binary("fadd", abs, bias);
        let sum = self.cv("bitcast", I32, sum);
        let sub = self.imm("sub", sum, 0x3f00_0000);
        let hi = self.imm("lshr", mag, 13);
        let odd = self.imm("and", hi, 1);
        let a = self.imm("add", mag, 0xfff - (112 << 23));
        let a = self.binary("add", a, odd);
        let normal = self.imm("lshr", a, 13);
        let a = self.select(tiny, sub, normal);
        let inf = self.iconst(I32, 0x7c00);
        let a = self.select(overflow, inf, a);
        let q = self.iconst(I32, 0x7e00);
        let a = self.select(nan, q, a);
        let a = self.binary("or", a, sign);
        self.cv("trunc", t, a)
    }
    fn endpoint(&mut self, index: Value, len: Value, elidable: bool) {
        self.effect(IrInst::BoundsCheck {
            index,
            len,
            elidable,
        });
        if elidable {
            return;
        }
        let bad = self.icmp("ugt", index, len);
        self.guard(bad, TrapReason::Bounds);
    }
    fn window(
        &mut self,
        args: &[Value],
        count: i64,
        size: i64,
        proven: bool,
        kernel: bool,
    ) -> super::Res<Value> {
        let (p, len, index) = (args[0], args[1], args[2]);
        self.endpoint(index, len, proven);
        let remaining = match (proven, count) {
            (false, _) => "sub",
            (true, 4) => "remaining4",
            (true, 8) => "remaining8",
            (true, 16) => "remaining16",
            _ => unreachable!("invalid SIMD width"),
        };
        let left = self.binary(remaining, len, index);
        let n = self.iconst(len.ty, count);
        self.endpoint(n, left, proven);
        // Native slices originate in checked ABI ranges or Silex storage.
        // Device entry points do not validate the header.
        if proven && !kernel {
            let bytes = self.imm("mul", index, size);
            return Ok(self.binary("add", p, bytes));
        }
        // Ensure the last byte of the window fits even for forged lengths.
        let limit = if len.ty == I64 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        let tail_bytes = count
            .checked_mul(size)
            .and_then(|n| n.checked_sub(1))
            .ok_or("SIMD extent overflow")?;
        let last = limit
            .checked_sub(u64::try_from(tail_bytes)?)
            .and_then(|v| v.checked_div(size.cast_unsigned()))
            .ok_or("invalid SIMD extent")?;
        let max = self.iconst(len.ty, last.cast_signed());
        self.endpoint(index, max, false);
        let bytes = self.imm("mul", index, size);
        let (addr, overflow) = self.checked("uadd", p, bytes);
        self.guard(overflow, TrapReason::AddressOverflow);
        let tail = self.iconst(len.ty, tail_bytes);
        let (_, overflow) = self.checked("uadd", addr, tail);
        self.guard(overflow, TrapReason::AddressOverflow);
        Ok(self.binary("add", p, bytes))
    }
    fn dot(&mut self, a: Value, b: Value, mut acc: Value, q4: bool) -> Value {
        for k in 0..8 {
            let packed = if q4 {
                let u = self.load(I8, a, k);
                Some(self.cv("zext", I32, u))
            } else {
                None
            };
            for j in 0..2 {
                let lane = 2 * k + j;
                let w = if let Some(u) = packed {
                    let nibble = if j == 0 {
                        self.imm("and", u, 15)
                    } else {
                        self.imm("lshr", u, 4)
                    };
                    self.imm("sub", nibble, 8)
                } else {
                    let w = self.load(I8, a, lane);
                    self.cv("sext", I32, w)
                };
                let y = self.load(I8, b, lane);
                let y = self.cv("sext", I32, y);
                let prod = self.binary("mul", w, y);
                acc = self.binary("add", acc, prod);
            }
        }
        acc
    }
}
impl Cx<'_, '_> {
    pub(super) fn numeric(
        &mut self,
        op: Numeric,
        args: &[Value],
        source: &[super::HirCallArg],
        out: Value,
        repr: &Layout,
    ) -> super::Res<Value> {
        let proven = op.window_width().is_some_and(|width| {
            self.proofs.is_some_and(|pr| {
                pr.window_elidable(self.p, self.f.id, &source[0].expr, &source[1].expr, width)
            })
        });
        let b = &mut self.b;
        let x = args.first().copied().unwrap_or(out);
        Ok(match op {
            GpuBarrier => {
                b.effect(IrInst::GpuBarrier);
                out
            }
            GpuWarpShuffleXor => b.one(F32, IrInst::GpuWarpShuffleXor(x, args[1])),
            GpuMma => {
                let mut acc = args[2];
                for j in 0..8 {
                    let a = b.load(Type::F16, x, j * 2);
                    let y = b.load(Type::F16, args[1], j * 2);
                    let a = b.widen_half(a);
                    let y = b.widen_half(y);
                    acc = b.one(F32, IrInst::GpuMmaStep(a, y, acc));
                }
                acc
            }
            F16FromBits | Bf16FromBits | F16ToBits | Bf16ToBits | F32FromBits | F64FromBits => {
                b.cv("bitcast", repr.scalar.unwrap(), x)
            }
            F32ToBits | F64ToBits => b.canonical(x),
            F16ToF32 | Bf16ToF32 => b.widen_half(x),
            F32ToF16 | F32ToBf16 => b.narrow_half(x, repr.scalar.unwrap()),
            I32ToF32 => b.cv("sitofp", F32, x),
            U32ToF32 => b.cv("uitofp", F32, x),
            F32ToF64 => b.cv("fpext", F64, x),
            F64ToF32 => b.cv("fptrunc", F32, x),
            F32ToI32Sat => b.cv("sat", I32, x),
            F32Sqrt => b.cv("sqrt", F32, x),
            F32Rsqrt => {
                let s = b.cv("sqrt", F32, x);
                let one = b.single(1.0);
                b.binary("fdiv", one, s)
            }
            F32Exp | F32Sin | F32Cos => b.transcendental(op, x),
            SimdHaddI32x4 => {
                let mut sum = b.load(I32, x, 0);
                for lane in 1..4 {
                    let v = b.load(I32, x, 4 * lane);
                    sum = b.binary("add", sum, v);
                }
                sum
            }
            SimdDotAccI8x16 | SimdDotAccQ4x16 => {
                let (a, y, acc) = match (op, args) {
                    (SimdDotAccQ4x16, [_, _, _, y, acc]) => {
                        let w = b.window(args, 8, 1, proven, self.f.is_kernel)?;
                        // The window guard can split the block for enclave cleanup.
                        let raw = b.load(Type::V8I8, w, 0);
                        let a = b.one(V16I8, IrInst::Cast(IrInst::SIMD_UNPACK_Q4X16, raw));
                        (a, *y, *acc)
                    }
                    (SimdDotAccI8x16, [x, y, acc]) => (b.load(V16I8, *x, 0), *y, *acc),
                    _ => return Err("invalid SIMD dot operand count".into()),
                };
                let y = b.load(V16I8, y, 0);
                let acc = b.load(V4I32, acc, 0);
                let dot = b.one(V4I32, IrInst::Binary(IrInst::SIMD_DOT_ACC_I8X16, a, y));
                let result = b.binary("add", dot, acc);
                b.store(result, out, 0);
                out
            }
            SimdDotI8x16 => b.dot(x, args[1], args[2], false),
            SimdDotQ4x16 => {
                let w = b.window(args, 8, 1, proven, self.f.is_kernel)?;
                b.dot(w, args[3], args[4], true)
            }
            SimdLoadF32x4 | SimdLoadF32x8 | SimdLoadF16x8 | SimdLoadI8x16 | SimdStoreF32x4
            | SimdStoreF32x8 | SimdStoreF16x8 | SimdLoadBf16x8 | SimdStoreBf16x8
            | SimdLoadI32x4 | SimdStoreI32x4 => {
                let t = match op {
                    SimdLoadF32x4 | SimdStoreF32x4 => V4F32,
                    SimdLoadF32x8 | SimdStoreF32x8 => V8F32,
                    SimdLoadF16x8 | SimdStoreF16x8 => V8F16,
                    SimdLoadBf16x8 | SimdStoreBf16x8 => Type::V8Bf16,
                    SimdLoadI32x4 | SimdStoreI32x4 => V4I32,
                    SimdLoadI8x16 => V16I8,
                    _ => unreachable!("not a SIMD memory operation"),
                };
                let size = i64::from(t.element().bytes());
                let p = b.window(
                    args,
                    i64::from(op.window_width().unwrap()),
                    size,
                    proven,
                    self.f.is_kernel,
                )?;
                let (src, dst) = if op.store() { (args[3], p) } else { (p, out) };
                let v = b.load(t, src, 0);
                b.store(v, dst, 0);
                out
            }
            SimdSplatF32x4 | SimdSplatF32x8 | SimdSplatI32x4 => {
                let t = match op {
                    SimdSplatF32x4 => V4F32,
                    SimdSplatF32x8 => V8F32,
                    SimdSplatI32x4 => V4I32,
                    _ => unreachable!("not a SIMD splat"),
                };
                let v = b.cv("splat", t, x);
                b.store(v, out, 0);
                out
            }
            SimdHaddF32x4 | SimdHaddF32x8 => {
                let n = if op == SimdHaddF32x4 { 4 } else { 8 };
                let mut lanes: Vec<_> = (0..n).map(|i| b.load(F32, x, i * 4)).collect();
                while lanes.len() > 1 {
                    lanes = lanes
                        .chunks_exact(2)
                        .map(|p| b.binary("fadd", p[0], p[1]))
                        .collect();
                }
                lanes[0]
            }
            SimdAddI32x4 => {
                let a = b.load(V4I32, x, 0);
                let y = b.load(V4I32, args[1], 0);
                let sum = b.binary("add", a, y);
                b.store(sum, out, 0);
                out
            }
            SimdBf16x8ToF32x8 => {
                let v = b.load(Type::V8Bf16, x, 0);
                let wide = b.cv(IrInst::SIMD_BF16X8_TO_F32X8, V8F32, v);
                b.store(wide, out, 0);
                out
            }
            SimdF16x8ToF32x8 | SimdF32x8ToF16x8 | SimdF32x8ToBf16x8 => {
                let half = if op == SimdF32x8ToBf16x8 {
                    Type::Bf16
                } else {
                    Type::F16
                };
                for i in 0..8 {
                    if op == SimdF16x8ToF32x8 {
                        let h = b.load(half, x, i * 2);
                        let a = b.widen_half(h);
                        b.store(a, out, i * 4);
                    } else {
                        let a = b.load(F32, x, i * 4);
                        let h = b.narrow_half(a, half);
                        b.store(h, out, i * 2);
                    }
                }
                out
            }
            SimdAddF32x4 | SimdAddF32x8 | SimdMulF32x4 | SimdMulF32x8 | SimdMulAddF32x4
            | SimdMulAddF32x8 => {
                let t = if repr.size == 16 { V4F32 } else { V8F32 };
                let a = b.load(t, x, 0);
                let y = b.load(t, args[1], 0);
                let mut v = b.binary(
                    if matches!(op, SimdAddF32x4 | SimdAddF32x8) {
                        "fadd"
                    } else {
                        "fmul"
                    },
                    a,
                    y,
                );
                if args.len() == 3 {
                    let c = b.load(t, args[2], 0);
                    v = b.binary("fadd", v, c);
                }
                b.store(v, out, 0);
                out
            }
        })
    }
}

impl Builder<'_> {
    fn double(&mut self, n: f64) -> Value {
        let bits = self.iconst(I64, n.to_bits().cast_signed());
        self.cv("bitcast", F64, bits)
    }
    fn polynomial(&mut self, x: Value, coeff: &[f64]) -> Value {
        let (last, rest) = coeff.split_last().unwrap();
        let mut y = self.double(*last);
        for &c in rest.iter().rev() {
            let p = self.binary("fmul", y, x);
            let c = self.double(c);
            y = self.binary("fadd", p, c);
        }
        y
    }
    fn exp(&mut self, x: Value) -> Value {
        // x = n ln(2) + r. Nearest n keeps |r| <= ln(2)/2. The
        // saturating conversion is defined even on the discarded Inf/NaN path.
        let xd = self.cv("fpext", F64, x);
        let log = self.double(std::f64::consts::LOG2_E);
        let scaled = self.binary("fmul", xd, log);
        let zero = self.single(0.0);
        let negative = self.icmp("olt", x, zero);
        let plus = self.double(0.5);
        let minus = self.double(-0.5);
        let bias = self.select(negative, minus, plus);
        let biased = self.binary("fadd", scaled, bias);
        let rounded = self.cv("fptrunc", F32, biased);
        let n = self.cv("sat", I32, rounded);
        let nd = self.cv("sitofp", F64, n);
        let ln = self.double(std::f64::consts::LN_2);
        let p = self.binary("fmul", nd, ln);
        let r = self.binary("fsub", xd, p);
        let e = self.imm("add", n, 1023);
        let e = self.cv("zext", I64, e);
        let e = self.imm("shl", e, 52);
        let scale = self.cv("bitcast", F64, e);
        // Degree-10 minimax fit to exp on [-0.347, 0.347]. All three
        // coefficient tables use Remez exchange with 65 decimal digits
        // and five iterations from Chebyshev extrema, then round to f64.
        // Evaluate without contraction and round only the final result to
        // f32. The normal-output error budget is four f32 ULPs.
        let y = self.polynomial(
            r,
            &[
                1.0,
                1.000_000_000_000_006_9,
                0.500_000_000_000_003_1,
                0.166_666_666_665_532_84,
                0.041_666_666_666_400_39,
                0.008_333_333_386_058_841,
                0.001_388_888_897_276_876,
                0.000_198_411_697_754_434_48,
                2.480_146_601_215_356e-05,
                2.764_038_643_296_292_4e-06,
                2.763_912_642_191_993_5e-07,
            ],
        );
        let y = self.binary("fmul", y, scale);
        let y = self.cv("fptrunc", F32, y);
        let lo = self.single(-104.0);
        let hi = self.single(89.0);
        let inf = self.single(f32::INFINITY);
        let under = self.icmp("ole", x, lo);
        let over = self.icmp("oge", x, hi);
        let y = self.select(under, zero, y);
        self.select(over, inf, y)
    }
    fn quadrant(&mut self, mag: Value) -> (Value, Value) {
        // Payne-Hanek reduction. Multiply the 24-bit significand by floor(2/pi * 2^192).
        // Base 2^32 limbs leave enough headroom for each carry in u64.
        let frac = self.imm("and", mag, 0x7f_ffff);
        let m = self.imm("or", frac, 0x80_0000);
        let m = self.cv("zext", I64, m);
        let mut carry = self.iconst(I64, 0);
        let mut limbs = vec![];
        for k in [
            0x3c43_9041,
            0xdb62_9599,
            0xf534_ddc0,
            0xfc27_57d1,
            0x4e44_1529,
            0xa2f9_836e,
        ] {
            let p = self.imm("mul", m, k);
            let p = self.binary("add", p, carry);
            limbs.push(self.imm("and", p, 0xffff_ffff));
            carry = self.imm("lshr", p, 32);
        }
        limbs.push(carry);
        limbs.push(self.iconst(I64, 0));
        // For |x| >= 0.5 the shift is 26..154. Keep two quadrant
        // bits and 62 fractional bits. No shift count reaches the word size.
        let exp = self.imm("lshr", mag, 23);
        let bias = self.iconst(I32, 280);
        let shift = self.binary("sub", bias, exp);
        let shift = self.cv("zext", I64, shift);
        let low = self.imm("and", shift, 31);
        let high = self.imm("xor", low, 31);
        let mut q = self.iconst(I64, 0);
        for i in 0..5 {
            let h = self.imm("shl", limbs[i + 1], 32);
            let w = self.binary("or", limbs[i], h);
            let w = self.binary("lshr", w, low);
            let top = self.imm("shl", limbs[i + 2], 33);
            let top = self.binary("shl", top, high);
            let bits = self.binary("or", w, top);
            let take = self.icmp_imm("uge", shift, 32 * i64::try_from(i).unwrap());
            q = self.select(take, bits, q);
        }
        let nearest = self.imm("add", q, 1 << 61);
        let quadrant = self.imm("lshr", nearest, 62);
        let residual = self.imm("shl", q, 2);
        let r = self.cv("sitofp", F64, residual);
        let unit = self.double(std::f64::consts::FRAC_PI_2 / 18_446_744_073_709_551_616.0);
        (quadrant, self.binary("fmul", r, unit))
    }
    fn transcendental(&mut self, op: Numeric, x: Value) -> Value {
        if op == F32Exp {
            return self.exp(x);
        }
        let bits = self.cv("bitcast", I32, x);
        let mag = self.imm("and", bits, 0x7fff_ffff);
        let abs = self.cv("bitcast", F32, mag);
        let abs = self.cv("fpext", F64, abs);
        let small = self.icmp_imm("ult", mag, 0x3f00_0000);
        let (q, r) = self.quadrant(mag);
        let zero = self.iconst(I64, 0);
        let q = self.select(small, zero, q);
        let r = self.select(small, abs, r);
        let z = self.binary("fmul", r, r);
        // Degree 6 and 7 minimax fits for sin(sqrt(z))/sqrt(z) and
        // cos(sqrt(z)) on [0, 0.617]. The residual has 62 fraction bits.
        let s = self.polynomial(
            z,
            &[
                1.0,
                -0.166_666_666_666_666_16,
                0.008_333_333_333_320_354,
                -0.000_198_412_698_286_435_2,
                2.755_731_337_385_625e-06,
                -2.505_071_654_635_842e-08,
                1.589_471_023_284_929_6e-10,
            ],
        );
        let s = self.binary("fmul", s, r);
        let c = self.polynomial(
            z,
            &[
                1.0,
                -0.5,
                0.041_666_666_666_666_45,
                -0.001_388_888_888_886_107_3,
                2.480_158_728_386_967e-05,
                -2.755_731_309_468_937_3e-07,
                2.087_558_197_140_492_5e-09,
                -1.135_335_865_938_090_7e-11,
            ],
        );
        let q = if op == F32Cos {
            self.imm("add", q, 1)
        } else {
            q
        };
        let odd = self.imm("and", q, 1);
        let odd = self.icmp_imm("ne", odd, 0);
        let y = self.select(odd, c, s);
        let neg = self.imm("and", q, 2);
        let neg = self.icmp_imm("ne", neg, 0);
        let neg = if op == F32Sin {
            let sign = self.icmp_imm("slt", bits, 0);
            self.binary("xor", neg, sign)
        } else {
            neg
        };
        let minus = self.cv("fneg", F64, y);
        let y = self.select(neg, minus, y);
        let y = self.cv("fptrunc", F32, y);
        let special = self.icmp_imm("uge", mag, 0x7f80_0000);
        let nan = self.single(f32::NAN);
        self.select(special, nan, y)
    }
}
