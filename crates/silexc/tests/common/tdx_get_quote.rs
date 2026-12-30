// Shared TDX GetQuote guest and reply for the M146 and M147 suites.
const GUEST: &str = r"
import core.tee {encode_tdx_get_quote_header,parse_tdx_get_quote_header,TDX_GET_QUOTE_STATUS_IN_FLIGHT,TDX_GET_QUOTE_STATUS_SUCCESS}
fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
 let u=cap_unsafe(root);
 let data=[8u8;64];
 var buf=[0u8;8192];
 if tee_tdx_get_report(data[..],inout buf[24..1048])!=0u64 {trap();}
 if !encode_tdx_get_quote_header(1024u32,inout buf[..24]) {trap();}
 copy_to_dma(buf[..],inout dma);
 var words=[99u64;1];
 if tee_tdx_get_quote(inout dma,0usize,8192usize,inout words[..])!=0u64 || words[0]!=0u64 {trap();}
 for i in 0..3 {
   let hdr=dma_read_pod[[u8;24]](dma,0usize);
   let pending=match parse_tdx_get_quote_header(hdr[..]){
     Option::None=>false,Option::Some(h)=>h.status==TDX_GET_QUOTE_STATUS_IN_FLIGHT
   };
   if !pending {
     copy_from_dma(dma,inout buf[..]);
     match parse_tdx_get_quote_header(buf[..]){
       Option::None=>{return;},
       Option::Some(h)=>{
         if h.status==TDX_GET_QUOTE_STATUS_SUCCESS {
           let payload=buf[24..24+(h.out_len as usize)];
           for j in 0..payload.len {dma_write_pod[u8](inout dma,j,payload[j]);}
           dma_write_u32(inout dma,8188usize,h.out_len);
         }
       }
     };
     return;
   }
 }
}";

fn reply(status: u64, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; TDX_GET_QUOTE_HDR_SIZE];
    bytes[..8].copy_from_slice(&TDX_GET_QUOTE_VERSION.to_le_bytes());
    bytes[8..16].copy_from_slice(&status.to_le_bytes());
    bytes[16..20].copy_from_slice(&u32::try_from(TDREPORT_SIZE).unwrap().to_le_bytes());
    bytes[20..24].copy_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    bytes.extend(payload);
    bytes
}
