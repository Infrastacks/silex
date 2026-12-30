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

// ---- AMD SEV-SNP VMSA & Intel TDX MSR / SMP / Per-vCPU Descriptor ABI (v2.16.0) ----

// AMD APM Vol. 2 Table B-4 / Linux struct sev_es_save_area segment layout
// (ES=0x00, CS=0x10, SS=0x20, DS=0x30, FS=0x40, GS=0x50, GDTR=0x60, LDTR=0x70, IDTR=0x80).
#[allow(dead_code)]
pub const VMSA_OFF_GS: usize = 0x50;
#[allow(dead_code)]
pub const VMSA_OFF_GS_BASE: usize = 0x58;
#[allow(dead_code)]
pub const VMSA_OFF_LDTR: usize = 0x70;
#[allow(dead_code)]
pub const VMSA_OFF_LDTR_BASE: usize = 0x78;
#[allow(dead_code)]
pub const VMSA_OFF_LDTR_END: usize = 0x80;

// Intel SDM / Intel TDX Module v1.5 msr_config_lookup.c entry 439 (MSR_BITMAP_FIXED_0).
#[allow(dead_code)]
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;

// Intel DCAP TDX Quote v4 module version selector & minimum quote length.
#[allow(dead_code)]
pub const TDX_QUOTE_V4_OFF_MODULE_VER: usize = 49;
#[allow(dead_code)]
pub const TDX_QUOTE_V4_MIN_LEN: usize = 1226;

// Unified measured RO per-vCPU descriptor table in Role::Descriptors[1024..3072].
#[allow(dead_code)]
pub const DESCRIPTORS_VCPU_TABLE_OFF: usize = 1024;
#[allow(dead_code)]
pub const DESCRIPTORS_VCPU_STRIDE: usize = 32;
#[allow(dead_code)]
pub const VCPU_DESC_OFF_GHCB_OFFSET: usize = 0;
#[allow(dead_code)]
pub const VCPU_DESC_OFF_GHCB_REGION_SPAN: usize = 8;
#[allow(dead_code)]
pub const VCPU_DESC_OFF_VCPU_ID: usize = 16;
#[allow(dead_code)]
pub const VCPU_DESC_OFF_VCPU_COUNT: usize = 24;

// Private measured __silex_smp_state (4,096 B, Role::Zero, RW | NX) layout.
#[allow(dead_code)]
pub const SMP_STATE_OFF_FLAGS: usize = 0;
#[allow(dead_code)]
pub const SMP_FLAG_BSP_CLAIMED: u64 = 1 << 0;
#[allow(dead_code)]
pub const SMP_FLAG_DISPATCH_ACTIVE: u64 = 1 << 1;
#[allow(dead_code)]
pub const SMP_STATE_OFF_EPOCH: usize = 8;
#[allow(dead_code)]
pub const SMP_STATE_OFF_FN_PTR: usize = 24;
#[allow(dead_code)]
pub const SMP_STATE_OFF_IN_PTR: usize = 32;
#[allow(dead_code)]
pub const SMP_STATE_OFF_IN_LEN: usize = 40;
#[allow(dead_code)]
pub const SMP_STATE_OFF_OUT_PTR: usize = 48;
#[allow(dead_code)]
pub const SMP_STATE_OFF_OUT_LEN: usize = 56;
#[allow(dead_code)]
pub const SMP_STATE_OFF_DONE_EPOCH: usize = 512;
#[allow(dead_code)]
pub const SMP_AP_STACK_BUDGET: u64 = 12_288;
#[allow(dead_code)]
pub const SMP_AP_STACK_SIZE: u64 = 16_384;

// Frozen v2.15.0 (b51e18c) M134 multi-vCPU IGVM byte-identical baseline pins
// for `module m fn main(sink root:RootCap){}` (non-SMP, non-GHCB).
#[allow(dead_code)]
pub const M134_BASELINE_SOURCE: &str = "fn main(sink root:RootCap){}";
#[allow(dead_code)]
pub const M134_BASELINE_SNP_V2_LEN: usize = 69_632;
#[allow(dead_code)]
pub const M134_BASELINE_SNP_V2_SHA256: &str =
    "a799c0aa7d486d3fab0c43831f3dc0b21a7c08c28c38019e4aedc73d491747ae";
#[allow(dead_code)]
pub const M134_BASELINE_SNP_V64_LEN: usize = 331_776;
#[allow(dead_code)]
pub const M134_BASELINE_SNP_V64_SHA256: &str =
    "7397ee498ec6caa944b707632bb240e0e6856e6259dc6cff52fc9eddf797d4f8";
#[allow(dead_code)]
pub const M134_BASELINE_TDX_V2_LEN: usize = 65_536;
#[allow(dead_code)]
pub const M134_BASELINE_TDX_V2_SHA256: &str =
    "1ca5e3d2f2bd5421a9369ff8db62c30c53a8246f7381f521165d0d4271dbcf59";
#[allow(dead_code)]
pub const M134_BASELINE_TDX_V64_LEN: usize = 73_728;
#[allow(dead_code)]
pub const M134_BASELINE_TDX_V64_SHA256: &str =
    "93371facded01579791cf948e01709b2cb89c4545c8429f12dbdf493ecc7d8ca";

// ---- Intel TDX Module v1.0/v1.5 ABI (TDG.MR.REPORT, v2.17.0) ----
// Transcribed from Intel TDX Module ABI Spec & Linux arch/x86/include/asm/shared/tdx_errno.h.

#[allow(dead_code)]
pub const TDCALL_LEAF_MR_REPORT: u64 = 4;
#[allow(dead_code)]
pub const TDX_SUCCESS: u64 = 0;
#[allow(dead_code)]
pub const TDX_OPERAND_BUSY_CLASS: u64 = 0x8000_0200_0000_0000;
#[allow(dead_code)]
pub const TDX_OPERAND_INVALID_CLASS: u64 = 0xC000_0100_0000_0000;
#[allow(dead_code)]
pub const TDREPORT_SIZE: usize = 1024;
#[allow(dead_code)]
pub const TDREPORT_ALIGN: u64 = 1024;
#[allow(dead_code)]
pub const TD_REPORTDATA_SIZE: usize = 64;
#[allow(dead_code)]
pub const TD_REPORTDATA_ALIGN: u64 = 64;
#[allow(dead_code)]
pub const TDREPORT_OFF_REPORTDATA: usize = 128;
#[allow(dead_code)]
pub const TDREPORT_OFF_MRTD: usize = 528;

// ---- AMD SEV-SNP GHCB Spec Rev 2.02 & Firmware ABI Pub #56860 (SNP_GUEST_REQUEST, v2.17.0) ----
// Transcribed from AMD GHCB Spec Rev 2.02, AMD SEV-SNP Firmware ABI Pub #56860,
// Linux include/uapi/linux/sev-guest.h, arch/x86/include/asm/sev.h, and
// drivers/virt/coco/sev-guest/sev-guest.c.

#[allow(dead_code)]
pub const GHCB_SW_EXITCODE_SNP_GUEST_REQUEST: u64 = 0x8000_0011;
#[allow(dead_code)]
pub const GHCB_VALID_BITMAP_SNP_GUEST_REQUEST_BYTE_3FE: u8 = 0x1C;
#[allow(dead_code)]
pub const GHCB_VALID_BITMAP_SNP_GUEST_REQUEST_QWORD_3F8: u64 = 0x1Cu64 << 48;
#[allow(dead_code)]
pub const SNP_GUEST_VMM_ERR_INVALID_LEN: u64 = 1u64 << 32;
#[allow(dead_code)]
pub const SNP_GUEST_VMM_ERR_BUSY: u64 = 2u64 << 32;

#[allow(dead_code)]
pub const SNP_GUEST_MSG_PAGE_SIZE: usize = 4096;
#[allow(dead_code)]
pub const SNP_GUEST_MSG_HDR_SIZE: usize = 96;
#[allow(dead_code)]
pub const SNP_GUEST_MSG_OFF_AUTHTAG: usize = 0;
#[allow(dead_code)]
pub const SNP_GUEST_MSG_OFF_SEQNO: usize = 32;
#[allow(dead_code)]
pub const SNP_GUEST_MSG_OFF_RSVD1: usize = 40;
#[allow(dead_code)]
pub const SNP_GUEST_MSG_OFF_ALGO: usize = 48;
#[allow(dead_code)]
pub const SNP_GUEST_MSG_AAD_LEN: usize = 48;
#[allow(dead_code)]
pub const SNP_AEAD_AES_256_GCM: u8 = 1;
#[allow(dead_code)]
pub const SNP_MSG_HDR_VER: u8 = 1;
#[allow(dead_code)]
pub const SNP_MSG_REPORT_REQ: u8 = 5;
#[allow(dead_code)]
pub const SNP_MSG_REPORT_RSP: u8 = 6;
#[allow(dead_code)]
pub const SNP_MSG_REPORT_VER: u8 = 1;
#[allow(dead_code)]
pub const SNP_MSG_REPORT_REQ_SIZE: usize = 96;
#[allow(dead_code)]
pub const SNP_MSG_REPORT_REQ_OFF_KEY_SEL: usize = 68;
#[allow(dead_code)]
pub const SNP_KEY_SEL_VCEK: u32 = 1;
#[allow(dead_code)]
pub const SNP_MSG_REPORT_RSP_HDR_SIZE: usize = 32;
#[allow(dead_code)]
pub const SNP_ATTESTATION_REPORT_SIZE: usize = 1184;
#[allow(dead_code)]
pub const SNP_MSG_REPORT_RSP_SIZE: usize = 1216;
#[allow(dead_code)]
pub const SNP_REPORT_OFF_VMPL: usize = 0x30;
#[allow(dead_code)]
pub const SNP_REPORT_OFF_REPORT_DATA: usize = 0x50;
#[allow(dead_code)]
pub const SNP_CHANNEL_MAX_REQUESTS: u32 = 8_388_608;

// ---- AMD SEV-SNP Secrets Page, Extended Guest Request (0x8000_0012) & VLEK (v2.18.0) ----
// Transcribed directly from AMD Pub #56860 rev 1.54-1.60, AMD Pub #56421 rev 2.04 §4.1.8,
// and AMD Pub #58369 rev 0.10 Table 9 (Milan/Genoa VLEK profile).

#[allow(dead_code)]
pub const SNP_SECRETS_PAGE_SIZE: usize = 4096;
#[allow(dead_code)]
pub const SNP_SECRETS_OFF_VERSION: usize = 0x00;
#[allow(dead_code)]
pub const SNP_SECRETS_VERSION_MIN: u32 = 2;
#[allow(dead_code)]
pub const SNP_SECRETS_VERSION_MAX: u32 = 5;
#[allow(dead_code)]
pub const SNP_SECRETS_OFF_IMI_EN: usize = 0x04;
#[allow(dead_code)]
pub const SNP_SECRETS_OFF_VMPCK0: usize = 0x20;
#[allow(dead_code)]
pub const SNP_SECRETS_OFF_VMPCK1: usize = 0x40;
#[allow(dead_code)]
pub const SNP_SECRETS_OFF_VMPCK2: usize = 0x60;
#[allow(dead_code)]
pub const SNP_SECRETS_OFF_VMPCK3: usize = 0x80;
#[allow(dead_code)]
pub const SNP_VMPCK_LEN: usize = 32;

#[allow(dead_code)]
pub const GHCB_SW_EXITCODE_SNP_EXT_GUEST_REQUEST: u64 = 0x8000_0012;
#[allow(dead_code)]
pub const GHCB_OFF_RAX: usize = 0x1F8;
#[allow(dead_code)]
pub const GHCB_OFF_RBX: usize = 0x318;
#[allow(dead_code)]
pub const GHCB_OFF_VALID_BITMAP_BYTE7: usize = 0x3F7;
#[allow(dead_code)]
pub const GHCB_VALID_BITMAP_RAX_BYTE7: u8 = 0x80;
#[allow(dead_code)]
pub const GHCB_OFF_VALID_BITMAP_BYTE12: usize = 0x3FC;
#[allow(dead_code)]
pub const GHCB_VALID_BITMAP_RBX_BYTE12: u8 = 0x08;
#[allow(dead_code)]
pub const GHCB_SNP_EXT_VALID_BITMAP_LO: u64 = 0x8000_0000_0000_0000;
#[allow(dead_code)]
pub const GHCB_SNP_EXT_VALID_BITMAP_HI: u64 = 0x001C_0008_0000_0000;

#[allow(dead_code)]
pub const SNP_CERT_TABLE_ENTRY_SIZE: usize = 24;
#[allow(dead_code)]
pub const SNP_CERT_TABLE_MAX_SLOTS: usize = 16;

// RFC 4122 big-endian wire GUIDs per AMD GHCB rev 2.04 §4.1.8.
#[allow(dead_code)]
pub const SNP_GUID_VCEK: [u8; 16] = [
    0x63, 0xda, 0x75, 0x8d, 0xe6, 0x64, 0x45, 0x64, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd,
];
#[allow(dead_code)]
pub const SNP_GUID_VLEK: [u8; 16] = [
    0xa8, 0x07, 0x4b, 0xc2, 0xa2, 0x5a, 0x48, 0x3e, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8, 0xa1,
];
#[allow(dead_code)]
pub const SNP_GUID_ASK: [u8; 16] = [
    0x4a, 0xb7, 0xb3, 0x79, 0xbb, 0xac, 0x4f, 0xe4, 0xa0, 0x2f, 0x05, 0xae, 0xf3, 0x27, 0xc7, 0x82,
];
#[allow(dead_code)]
pub const SNP_GUID_ARK: [u8; 16] = [
    0xc0, 0xb4, 0x06, 0xa4, 0xa8, 0x03, 0x49, 0x52, 0x97, 0x43, 0x3f, 0xb6, 0x01, 0x4c, 0xd0, 0xae,
];
#[allow(dead_code)]
pub const SNP_GUID_CRL: [u8; 16] = [
    0x92, 0xf8, 0x1b, 0xc3, 0x58, 0x11, 0x4d, 0x3d, 0x97, 0xff, 0xd1, 0x9f, 0x88, 0xdc, 0x67, 0xea,
];

#[allow(dead_code)]
pub const SNP_KEY_SEL_VLEK: u32 = 2;
#[allow(dead_code)]
pub const SNP_REPORT_OFF_FLAGS: usize = 0x48;
#[allow(dead_code)]
pub const SNP_REPORT_FLAGS_SIGNING_KEY_MASK: u8 = 0x1C;
#[allow(dead_code)]
pub const SNP_SIGNING_KEY_VCEK: u8 = 0x00;
#[allow(dead_code)]
pub const SNP_SIGNING_KEY_VLEK: u8 = 0x04;
#[allow(dead_code)]
pub const AMD_OID_CSP_ID: &str = "1.3.6.1.4.1.3704.1.5";

// ---- Intel TDX GHCI v1.5 TDG.VP.VMCALL<GetQuote> (v2.18.0) ----
// Transcribed directly from Intel TDX GHCI v1.5 §3.3 & Linux uapi/asm/tdx.h.

#[allow(dead_code)]
pub const TDG_VP_VMCALL_LEAF: u64 = 0;
#[allow(dead_code)]
pub const TDG_VP_VMCALL_MASK_GET_QUOTE: u64 = 0x3C00;
#[allow(dead_code)]
pub const TDG_VP_VMCALL_SUBFUNC_GET_QUOTE: u64 = 0x10002;
#[allow(dead_code)]
pub const TDX_GET_QUOTE_HDR_SIZE: usize = 24;
#[allow(dead_code)]
pub const TDX_GET_QUOTE_VERSION: u64 = 1;
#[allow(dead_code)]
pub const TDX_GET_QUOTE_STATUS_SUCCESS: u64 = 0;
#[allow(dead_code)]
pub const TDX_GET_QUOTE_STATUS_IN_FLIGHT: u64 = u64::MAX;
#[allow(dead_code)]
pub const TDX_GET_QUOTE_STATUS_ERROR: u64 = 0x8000_0000_0000_0000;
#[allow(dead_code)]
pub const TDX_GET_QUOTE_STATUS_SERVICE_UNAVAILABLE: u64 = 0x8000_0000_0000_0001;

// ---- NIST SP 800-38D & RFC 8439 AEAD Length / Counter Ceilings (v2.19.0 / M148) ----

#[allow(dead_code)]
pub const AES_GCM_MAX_PT_BYTES: u64 = 68_719_476_704; // (2^32 - 2) * 16
#[allow(dead_code)]
pub const CHACHA20_POLY1305_MAX_PT_BYTES: u64 = 274_877_906_880; // (2^32 - 1) * 64
#[allow(dead_code)]
pub const AEAD_MAX_AAD_BYTES: u64 = 2_305_843_009_213_693_951; // 2^61 - 1
#[allow(dead_code)]
pub const AEAD_BLOCK_LEN_GUARD_MARGIN: usize = 63;

// ---- AMD Pub #56860 rev 1.58 Tables 19-20 MSG_KEY_REQ / MSG_KEY_RSP & FLAGS (v2.19.0 / M149-M150) ----

#[allow(dead_code)]
pub const SNP_MSG_TYPE_KEY_REQ: u8 = 3;
#[allow(dead_code)]
pub const SNP_MSG_TYPE_KEY_RSP: u8 = 4;
#[allow(dead_code)]
pub const SNP_MSG_KEY_VERSION_1: u8 = 1;
#[allow(dead_code)]
pub const SNP_MSG_KEY_REQ_V1_LEN: usize = 32;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_V1_LEN: usize = 64;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_SNAPSHOT_LEN: usize = 160; // 96-byte header + 64-byte ciphertext

// Unambiguous dword-0 key-root selectors:
// bit 0 = ROOT_KEY_SELECT (0 = endorsement root, 1 = VMRK)
// bits 2:1 = KEY_SEL (1 = explicit VCEK, 2 = explicit VLEK; 0 rejected as ambiguous)
#[allow(dead_code)]
pub const SNP_KEY_ROOT_VMRK: u32 = 1;
#[allow(dead_code)]
pub const SNP_KEY_ROOT_VCEK: u32 = 2;
#[allow(dead_code)]
pub const SNP_KEY_ROOT_VLEK: u32 = 4;

#[allow(dead_code)]
pub const SNP_MSG_KEY_REQ_OFF_ROOT_SELECT: usize = 0x00;
#[allow(dead_code)]
pub const SNP_MSG_KEY_REQ_OFF_RSVD: usize = 0x04;
#[allow(dead_code)]
pub const SNP_MSG_KEY_REQ_OFF_GUEST_FIELD_SELECT: usize = 0x08;
#[allow(dead_code)]
pub const SNP_MSG_KEY_REQ_OFF_VMPL: usize = 0x10;
#[allow(dead_code)]
pub const SNP_MSG_KEY_REQ_OFF_GUEST_SVN: usize = 0x14;
#[allow(dead_code)]
pub const SNP_MSG_KEY_REQ_OFF_TCB_VERSION: usize = 0x18;

#[allow(dead_code)]
pub const SNP_GUEST_FIELD_POLICY: u64 = 1u64 << 0;
#[allow(dead_code)]
pub const SNP_GUEST_FIELD_IMAGE_ID: u64 = 1u64 << 1;
#[allow(dead_code)]
pub const SNP_GUEST_FIELD_FAMILY_ID: u64 = 1u64 << 2;
#[allow(dead_code)]
pub const SNP_GUEST_FIELD_MEASUREMENT: u64 = 1u64 << 3;
#[allow(dead_code)]
pub const SNP_GUEST_FIELD_GUEST_SVN: u64 = 1u64 << 4;
#[allow(dead_code)]
pub const SNP_GUEST_FIELD_TCB_VERSION: u64 = 1u64 << 5;
#[allow(dead_code)]
pub const SNP_GUEST_FIELD_VALID_MASK: u64 = 0x3F;

#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_OFF_STATUS: usize = 0x00;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_OFF_RSVD: usize = 0x04;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_RSVD_LEN: usize = 28;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_OFF_DERIVED_KEY: usize = 0x20;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_DERIVED_KEY_LEN: usize = 32;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_STATUS_SUCCESS: u32 = 0x00;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_STATUS_INVALID_PARAM: u32 = 0x16;
#[allow(dead_code)]
pub const SNP_MSG_KEY_RSP_STATUS_INVALID_KEY: u32 = 0x27;

// ATTESTATION_REPORT.FLAGS (u32 LE at offset 0x48 = bytes 72..76)
#[allow(dead_code)]
pub const SNP_REPORT_FLAGS_AUTHOR_KEY_EN: u32 = 0x01;
#[allow(dead_code)]
pub const SNP_REPORT_FLAGS_MASK_CHIP_KEY: u32 = 0x02;
#[allow(dead_code)]
pub const SNP_REPORT_FLAGS_SIGNING_KEY_MASK_U32: u32 = 0x1C;
#[allow(dead_code)]
pub const SNP_REPORT_FLAGS_RESERVED_MASK: u32 = 0xFFFF_FFE0;
#[allow(dead_code)]
pub const SNP_REPORT_FLAGS_RESERVED_BYTE0_MASK: u8 = 0xE0;
#[allow(dead_code)]
pub const SNP_REPORT_FLAGS_VCEK_FORBIDDEN_BYTE0_MASK: u8 = 0xE2;
#[allow(dead_code)]
pub const SNP_REPORT_OFF_CHIP_ID: usize = 0x1A0;
#[allow(dead_code)]
pub const SNP_REPORT_CHIP_ID_LEN: usize = 64;

// ---- TCG DICE v1.1 rev 18 §6.1.1.1 & NVIDIA Legacy Opaque Data (v2.19.0 / M150) ----

// BIT STRING byte 0 (after unused-bits byte): bits 1=notSecure (0x40), 2=recovery (0x20), 3=debug (0x10)
#[allow(dead_code)]
pub const TCG_DICE_FLAGS_MASK_OPMODE_BITS: u8 = 0x70;
#[allow(dead_code)]
pub const TCG_DICE_OID_MULTI_TCB_INFO_COMP: &str = "2.23.133.5.4.8";
#[allow(dead_code)]
pub const TCG_DICE_OID_MULTI_TCB_INFO_COMP_DER: [u8; 8] = [
    0x06, 0x06, 0x67, 0x81, 0x05, 0x05, 0x04, 0x08,
];

#[allow(dead_code)]
pub const NVIDIA_OPAQUE_FIELD_ID_VERSION: u16 = 34; // 0x22
#[allow(dead_code)]
pub const NVIDIA_OPAQUE_VERSION_LEN: usize = 2;
#[allow(dead_code)]
pub const NVIDIA_OPAQUE_LEGACY_MAX_VERSION: u16 = 2;
