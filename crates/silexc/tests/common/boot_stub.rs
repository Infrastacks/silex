// Shared boot stub measurement for the M143 and M147 gates.
/// Return the file offset of the page that is loaded at `gpa`.
fn page_offset(image: &[u8], gpa: u64) -> usize {
    let word = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let page = |at: usize| u64::from_le_bytes(image[at + 8..at + 16].try_into().unwrap());
    let mut at = 72;
    while word(at) != IGVM_VHT_PAGE_DATA || page(at) != gpa {
        at += igvm_vht_aligned_size(word(at + 4) as usize);
    }
    word(at + 20) as usize
}
const MEMSET: [u8; 14] = [
    0x49, 0x89, 0xf8, 0x89, 0xf0, 0x48, 0x89, 0xd1, 0xf3, 0xaa, 0x4c, 0x89, 0xc0, 0xc3,
];
/// The `memset` helper starts the linked text, which follows the stub. The
/// whole region before it counts, because an instruction can end in zeros.
fn stub_len(page: &[u8]) -> usize {
    let found: Vec<_> = (0..page.len())
        .filter(|&i| page[i..].starts_with(&MEMSET))
        .collect();
    let [text] = found[..] else {
        panic!("memset at {found:?}")
    };
    text
}
fn stub_fits(len: usize) -> bool {
    len > 0 && len <= 1_024
}
