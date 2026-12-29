//! Shared-window entry code. Branch sites name the displacement,
//! so the origin of each relative jump is always site + 4.
use super::{PAGE, Result, imm};

pub(super) fn branch(c: &mut Vec<u8>, op: &[u8]) -> usize {
    c.extend(op);
    c.extend([0; 4]);
    c.len() - 4
}
pub(super) fn patch(c: &mut [u8], site: usize, target: usize) -> Result<()> {
    let delta =
        i32::try_from(target as i128 - site as i128 - 4).map_err(|_| "IGVM branch out of range")?;
    c[site..site + 4].copy_from_slice(&delta.to_le_bytes());
    Ok(())
}
fn cursor(c: &mut Vec<u8>, start: u64, count: u64) {
    c.extend([0x49, 0xb8]); // movabs r8,start
    c.extend(start.to_le_bytes());
    c.extend([0x49, 0xb9]); // movabs r9,count
    c.extend(count.to_le_bytes());
}
pub(super) fn psc(c: &mut Vec<u8>, start: u64, len: u64) -> Result<[usize; 2]> {
    cursor(c, start, len / PAGE);
    psc_loop(c)
}

fn psc_reg(c: &mut Vec<u8>) -> Result<[usize; 2]> {
    c.extend([0x49, 0x89, 0xd8]); // r8 = rbx
    imm(c, &[0x41, 0xb9], 1);
    psc_loop(c)
}

fn psc_loop(c: &mut Vec<u8>) -> Result<[usize; 2]> {
    let again = c.len();
    c.extend([0x44, 0x89, 0xc0]); // eax = r8d
    imm(c, &[0x0d], 0x014);
    c.extend([0x4c, 0x89, 0xc2, 0x48, 0xc1, 0xea, 32]); // rdx = r8 >> 32
    imm(c, &[0x81, 0xca], 2 << 20); // shared
    imm(c, &[0xb9], 0xc001_0130);
    c.extend([0x0f, 0x30, 0xf3, 0x0f, 1, 0xd9]); // wrmsr; vmgexit
    imm(c, &[0xb9], 0xc001_0130);
    c.extend([0x0f, 0x32, 0x83, 0xf8, 0x15]); // rdmsr; cmp eax,15h (including reserved bits)
    let bad_response = branch(c, &[15, 0x85]);
    c.extend([0x85, 0xd2]); // test edx,edx
    let error = branch(c, &[15, 0x85]);
    imm(c, &[0x49, 0x81, 0xc0], PAGE);
    c.extend([0x49, 0xff, 0xc9]); // dec r9
    let repeat = branch(c, &[15, 0x85]);
    patch(c, repeat, again)?;
    c.extend([
        0x31, 0xc0, 0x31, 0xc9, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9,
    ]);
    Ok([bad_response, error])
}

pub(super) fn map_gpa(c: &mut Vec<u8>, start: u64, len: u64) -> Result<Vec<usize>> {
    let mut fail = Vec::new();
    cursor(c, start, len);
    imm(c, &[0xbb], (len / PAGE * 4 + 16).min(4096));
    imm(c, &[0xbd], 4);
    c.extend([0x48, 0xbe]);
    c.extend((1u64 << 47).to_le_bytes());
    // Only R10..R13 are exposed. Reconstruct all four even on a stalled retry.
    let again = c.len();
    c.extend([0x31, 0xc0]);
    imm(c, &[0xb9], 0x3c00);
    c.extend([0x45, 0x31, 0xd2]);
    imm(c, &[0x41, 0xbb], 0x10001);
    c.extend([0x4d, 0x89, 0xc4, 0x49, 0x09, 0xf4, 0x4d, 0x89, 0xcd]); // r12=r8|rsi; r13=r9
    c.extend([0x66, 15, 1, 0xcc, 0x48, 0x85, 0xc0]);
    fail.push(branch(c, &[15, 0x85]));
    c.extend([0x4d, 0x85, 0xd2]); // test r10,r10
    let success = branch(c, &[15, 0x84]);
    c.extend([0x49, 0x83, 0xfa, 1]); // cmp r10,1
    fail.push(branch(c, &[15, 0x85]));
    c.extend([0x48, 0xff, 0xcb]); // dec rbx
    fail.push(branch(c, &[15, 0x84]));
    c.extend([0x4c, 0x89, 0xd8, 0x48, 0xc1, 0xe8, 47, 0x48, 0x83, 0xf8, 1]); // r11 >> 47 == 1
    fail.push(branch(c, &[15, 0x85]));
    imm(c, &[0x41, 0xf7, 0xc3], PAGE - 1); // test r11d,fffh
    fail.push(branch(c, &[15, 0x85]));
    // Check the untagged distance without forming a tagged exclusive end.
    c.extend([0x49, 0x31, 0xf3, 0x4c, 0x89, 0xd8, 0x4c, 0x29, 0xc0]); // r11 ^= rsi; rax = r11-r8
    fail.push(branch(c, &[15, 0x82])); // borrow
    let stalled = branch(c, &[15, 0x84]);
    c.extend([0x4c, 0x39, 0xc8]); // cmp rax,r9
    fail.push(branch(c, &[15, 0x83]));
    c.extend([0x4d, 0x89, 0xd8, 0x49, 0x29, 0xc1]); // r8=r11; r9-=rax
    imm(c, &[0xbd], 4);
    let repeat = branch(c, &[0xe9]);
    patch(c, repeat, again)?;
    let stall = c.len();
    patch(c, stalled, stall)?;
    c.extend([0x48, 0xff, 0xcd]); // dec rbp
    let retry = branch(c, &[15, 0x85]);
    patch(c, retry, again)?;
    fail.push(branch(c, &[0xe9]));
    let clear = c.len();
    patch(c, success, clear)?;
    for reg in [0, 1, 2, 3, 5, 6] {
        c.extend([0x31, 0xc0 + 9 * reg]);
    }
    for reg in 0..6 {
        c.extend([0x45, 0x31, 0xc0 + 9 * reg]);
    }
    Ok(fail)
}

// All linker-owned pages are below the 16 MiB boot ceiling.
fn request(c: &mut Vec<u8>, value: u64) {
    imm(c, &[0xb8], value);
    exchange(c);
}

fn exchange(c: &mut Vec<u8>) {
    c.extend([0x31, 0xd2]);
    imm(c, &[0xb9], 0xc001_0130);
    c.extend([15, 0x30, 0xf3, 15, 1, 0xd9]);
    imm(c, &[0xb9], 0xc001_0130);
    c.extend([15, 0x32]);
}

// RBX holds the page GPA throughout. Clobbers RAX, RCX, RDX, RDI, R8 and R9.
pub(super) fn ghcb_init(c: &mut Vec<u8>) -> Result<Vec<usize>> {
    let mut fail = Vec::new();
    request(c, 2);
    imm(c, &[0x25], 0xff00_0fff); // C-bit position and response code
    imm(c, &[0x3d], 0x3300_0001);
    fail.push(branch(c, &[15, 0x85]));
    c.extend([0x66, 0x83, 0xfa, 3]); // min (dx) < 3
    fail.push(branch(c, &[15, 0x83]));
    imm(c, &[0x81, 0xfa], 2 << 16); // max (edx >> 16) >= 2
    fail.push(branch(c, &[15, 0x82]));
    request(c, 0x80);
    imm(c, &[0x25], 0x1fff);
    imm(c, &[0x3d], 0x1081);
    fail.push(branch(c, &[15, 0x85]));
    // No PAGE_DATA means no validation to rescind. First touch follows PSC.
    fail.extend(psc_reg(c)?);
    c.extend([0x48, 0x89, 0xdf]); // rdi = rbx
    imm(c, &[0xb9], PAGE / 8);
    c.extend([0x31, 0xc0, 0xfc, 0xf3, 0x48, 0xab]); // cld; rep stosq
    c.extend([0x89, 0xd8, 0x83, 0xc8, 0x12]); // eax = ebx | REG_GPA_REQ
    exchange(c);
    c.extend([0x89, 0xd9, 0x83, 0xc9, 0x13, 0x39, 0xc8]); // cmp eax, ebx | REG_GPA_RESP
    fail.push(branch(c, &[15, 0x85]));
    c.extend([0x85, 0xd2]);
    fail.push(branch(c, &[15, 0x85]));
    c.extend([0x89, 0xd8]); // eax = ebx, never the advanced stosq cursor
    arm(c);
    c.push(0xc3);
    Ok(fail)
}

pub(super) fn restore(c: &mut Vec<u8>, g: u64) {
    imm(c, &[0xb8], g);
    arm(c);
}

fn arm(c: &mut Vec<u8>) {
    imm(c, &[0xb9], 0xc001_0130);
    c.extend([0x31, 0xd2, 15, 0x30]);
    for reg in [0, 1, 2, 7] {
        c.extend([0x31, 0xc0 + 9 * reg]);
    }
    c.extend([0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9]);
}
