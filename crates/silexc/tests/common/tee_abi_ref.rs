// Independent TEE / IGVM ABI reference constants shared across M132–M135 tests.
// Transcribed directly from AMD Pub 56421 / Linux sev-common.h & svm.h,
// Intel DCAP QVL QuoteV5 / TcbLevelCheck.cpp, and microsoft/igvm igvm_defs.

// ---- AMD SEV-ES / SEV-SNP GHCB v2 ----

#[allow(dead_code)]
pub const MSR_AMD64_SEV_ES_GHCB: u32 = 0xC001_0130;

#[allow(dead_code)]
pub const GHCB_MSR_SEV_INFO_REQ: u64 = 0x002;
#[allow(dead_code)]
pub const GHCB_MSR_SEV_INFO_RESP: u64 = 0x001;
#[allow(dead_code)]
pub const GHCB_MSR_SEV_INFO_MAX_SHIFT: u32 = 48;
#[allow(dead_code)]
pub const GHCB_MSR_SEV_INFO_MIN_SHIFT: u32 = 32;
#[allow(dead_code)]
pub const GHCB_MSR_SEV_INFO_CBIT_SHIFT: u32 = 24;
#[allow(dead_code)]
pub const GHCB_MSR_SEV_INFO_POS_V1_2_CBIT51: u64 = 0x0002_0001_3300_0001;
#[allow(dead_code)]
pub const GHCB_MSR_SEV_INFO_POS_V2_2_CBIT51: u64 = 0x0002_0002_3300_0001;

#[allow(dead_code)]
pub const GHCB_MSR_REG_GPA_REQ: u64 = 0x012;
#[allow(dead_code)]
pub const GHCB_MSR_REG_GPA_RESP: u64 = 0x013;

#[allow(dead_code)]
pub const GHCB_MSR_PSC_REQ: u64 = 0x014;
#[allow(dead_code)]
pub const GHCB_MSR_PSC_RESP: u64 = 0x015;

#[allow(dead_code)]
pub const GHCB_MSR_HV_FT_REQ: u64 = 0x080;
#[allow(dead_code)]
pub const GHCB_MSR_HV_FT_RESP: u64 = 0x081;
#[allow(dead_code)]
pub const GHCB_HV_FT_SNP_BIT: u64 = 1u64 << 12;

#[allow(dead_code)]
pub const GHCB_MSR_TERM_REQ: u64 = 0x100;
#[allow(dead_code)]
pub const GHCB_TERM_VC: u64 = 0x001d_2100;
#[allow(dead_code)]
pub const GHCB_TERM_BOOT_NEG: u64 = 0x001e_2100;
#[allow(dead_code)]
pub const GHCB_TERM_DUP_BSP: u64 = 0x001f_2100;

#[allow(dead_code)]
pub const GHCB_OFF_SW_EXIT_CODE: usize = 0x390;
#[allow(dead_code)]
pub const GHCB_OFF_SW_EXIT_INFO_1: usize = 0x398;
#[allow(dead_code)]
pub const GHCB_OFF_SW_EXIT_INFO_2: usize = 0x3A0;
#[allow(dead_code)]
pub const GHCB_OFF_SW_SCRATCH: usize = 0x3A8;
#[allow(dead_code)]
pub const GHCB_OFF_VALID_BITMAP: usize = 0x3F0;
#[allow(dead_code)]
pub const GHCB_OFF_VALID_BITMAP_BYTE14: usize = 0x3FE;
#[allow(dead_code)]
pub const GHCB_VALID_BITMAP_MMIO_BYTE14: u8 = 0x3C; // bits 114..=117
#[allow(dead_code)]
pub const GHCB_OFF_SHARED_BUFFER: usize = 0x800;
#[allow(dead_code)]
pub const GHCB_SHARED_BUFFER_LEN: usize = 2032;
#[allow(dead_code)]
pub const GHCB_OFF_PROTOCOL_VERSION: usize = 0xFFA;
#[allow(dead_code)]
pub const GHCB_PROTOCOL_VERSION_2: u16 = 2;
#[allow(dead_code)]
pub const GHCB_OFF_USAGE: usize = 0xFFC;
#[allow(dead_code)]
pub const GHCB_USAGE_STANDARD: u32 = 0;

#[allow(dead_code)]
pub const SVM_VMGEXIT_MMIO_READ: u64 = 0x8000_0001;
#[allow(dead_code)]
pub const SVM_VMGEXIT_MMIO_WRITE: u64 = 0x8000_0002;
#[allow(dead_code)]
pub const SEV_SNP_CBIT_POS: u8 = 51;

// ---- Intel DCAP TDX Quote v5 ----

#[allow(dead_code)]
pub const TDX_QUOTE_V5_VERSION: u16 = 5;
#[allow(dead_code)]
pub const TDX_QUOTE_ATT_KEY_ECDSA_P256: u16 = 2;
#[allow(dead_code)]
pub const TDX_QUOTE_TEE_TYPE_TDX: u32 = 0x81;

#[allow(dead_code)]
pub const TDX_QUOTE_V5_DESC_OFF: usize = 48;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_BODY_OFF: usize = 54;

#[allow(dead_code)]
pub const TDX_QUOTE_BODY_TD10: u16 = 2;
#[allow(dead_code)]
pub const TDX_QUOTE_BODY_TD10_SIZE: u32 = 584;
#[allow(dead_code)]
pub const TDX_QUOTE_BODY_TD15: u16 = 3;
#[allow(dead_code)]
pub const TDX_QUOTE_BODY_TD15_SIZE: u32 = 648;
#[allow(dead_code)]
pub const TDX_QUOTE_BODY_TD15EX_UNSUPPORTED: u16 = 4;

#[allow(dead_code)]
pub const TDX_QUOTE_V5_TD10_SIGNED_LEN: usize = 638;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_TD15_SIGNED_LEN: usize = 702;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_TD10_MIN_LEN: usize = 1233;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_TD15_MIN_LEN: usize = 1297;

#[allow(dead_code)]
pub const TDX_QUOTE_V5_OFF_TEE_TCB_SVN: usize = 54;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_OFF_MODULE_VER: usize = 55;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_OFF_TDATTRIBUTES: usize = 174;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_OFF_TEE_TCB_SVN_2: usize = 638;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_OFF_MODULE_VER_2: usize = 639;
#[allow(dead_code)]
pub const TDX_QUOTE_V5_OFF_MRSERVICETD: usize = 654;

#[allow(dead_code)]
pub const TDX_TDATTRIBUTES_DEBUG_BIT: u64 = 1u64 << 0;
#[allow(dead_code)]
pub const TDX_TDATTRIBUTES_MIGRATABLE_BIT: u64 = 1u64 << 29;

// ---- IGVM v1 Directives (microsoft/igvm igvm_defs) ----

#[allow(dead_code)]
pub const IGVM_VHT_SUPPORTED_PLATFORM: u32 = 0x001;
#[allow(dead_code)]
pub const IGVM_VHT_GUEST_POLICY: u32 = 0x101;
#[allow(dead_code)]
pub const IGVM_VHT_PARAMETER_AREA: u32 = 0x301;
#[allow(dead_code)]
pub const IGVM_VHT_PARAMETER_AREA_PAYLOAD_LEN: u32 = 16;
#[allow(dead_code)]
pub const IGVM_VHT_PAGE_DATA: u32 = 0x302;
#[allow(dead_code)]
pub const IGVM_VHT_PAGE_DATA_PAYLOAD_LEN: u32 = 24;
#[allow(dead_code)]
pub const IGVM_VHT_PARAMETER_INSERT: u32 = 0x303;
#[allow(dead_code)]
pub const IGVM_VHT_PARAMETER_INSERT_PAYLOAD_LEN: u32 = 16;
#[allow(dead_code)]
pub const IGVM_VHT_VP_CONTEXT: u32 = 0x304;
#[allow(dead_code)]
pub const IGVM_VHT_VP_CONTEXT_PAYLOAD_LEN: u32 = 20;
#[allow(dead_code)]
pub const IGVM_VHT_VP_COUNT_PARAMETER: u32 = 0x307;
#[allow(dead_code)]
pub const IGVM_VHT_VP_COUNT_PARAMETER_PAYLOAD_LEN: u32 = 8;

#[allow(dead_code)]
pub const SEV_SNP_INITIAL_VMSA_GPA: u64 = 0xFFFF_FFFF_F000;
#[allow(dead_code)]
pub const IGVM_VHT_HEADER_SIZE: usize = 8;

#[allow(dead_code)]
pub const fn igvm_vht_aligned_size(payload_len: usize) -> usize {
    IGVM_VHT_HEADER_SIZE + ((payload_len + 7) & !7)
}
