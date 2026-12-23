use super::PROFILE;
use std::{fs, path::PathBuf, process::Command, sync::OnceLock};
const POLICY: &str = r#"[policy]
capabilities = ["Crypto","Declassify"]
trusted_ffi_files = ["sample.sx"]
[[ffi_imports]]
symbol = "foreign_stack"
caps = ["Crypto"]
params = ["let u64@host", "let u64@host", "let u64@host", "let u64@host", "let u64@host", "let u64@host", "let u64@host", "let u64@host", "let u64@host", "let u32@host", "let u16@host", "let u8@host", "let bool@host"]
ret = "bool@host"
[[ffi_imports]]
symbol = "foreign_bool"
caps = ["Crypto"]
params = ["let Slice[u8]@host","inout bool@host"]
ret = "bool@host"
[[ffi_imports]]
symbol = "foreign_enum"
caps = ["Crypto"]
params = ["inout Color@host"]
ret = "Color@host"
"#;
const SOURCE: &str = r#"
module sample
repr(i8) enum SignedByte { First, Second }
repr(i16) enum SignedShort { First, Second }
export "C" fn enum8(let x:SignedByte)->SignedByte{x}
export "C" fn enum16(let x:SignedShort)->SignedShort{x}
export "C" fn neg8()->i8{-1i8}
export "C" fn neg16()->i16{-1i16}
export "C" fn id8(let x:i8)->i8{x}
export "C" fn id16(let x:i16)->i16{x}
export "C" fn sum8(let x:i8,let y:i8)->i8{x+y}
export "C" fn add8(let x:i8,let y:i8)->i32{match checked_add_i8(x,y){Option::Some(v)=>v as i32,Option::None=>999i32,}}
export "C" fn sub8(let x:i8,let y:i8)->i32{match checked_sub_i8(x,y){Option::Some(v)=>v as i32,Option::None=>999i32,}}
export "C" fn mul16(let x:i16,let y:i16)->i32{match checked_mul_i16(x,y){Option::Some(v)=>v as i32,Option::None=>99999i32,}}
export "C" fn packed_args(let a:u64,let b:u64,let c:u64,let d:u64,let e:u64,let f:u64,let g:u64,let h:u64,let s0:u64,let s1:u32,let s2:u16,let s3:u8,let s4:bool)->bool{
 a==1 && b==2 && c==3 && d==4 && e==5 && f==6 && g==7 && h==8 &&
 s0==9000000000 && s1==4000000000 && s2==60000 && s3==250 && s4
}
export "C" fn call_packed(let c:cap Crypto)->bool{
 var first:u64=123456789;
 var second:u64=987654321;
 let ok=foreign_stack(1,2,3,4,5,6,7,8,9000000000,4000000000,60000,250,true);
 ok && first==123456789 && second==987654321
}
fn write_unapproved(inout buf:[u8;4]@enclave,let secret2:u8@enclave)->usize{buf[0]=secret2;0usize}
export "C" fn approved(let d:cap Declassify,let secret2:u8@enclave)->u8{
 var buf:[u8;4]@enclave=[1u8;4];
 declassify(buf,d)[write_unapproved(inout buf,secret2)]
}
fn overwrite(inout a:[u8;4])->usize{a[0]=99u8;0usize}
export "C" fn block_value()->u8{var a:[u8;4]=[1u8;4];({a})[overwrite(inout a)]}
fn overwrite_opt(inout o:Option[[u8;4]])->usize{o=Option::Some([99u8;4]);0usize}
fn try_value()->Option[u8]{
 var o:Option[[u8;4]]=Option::Some([1u8;4]);
 Option::Some((o?)[overwrite_opt(inout o)])
}
export "C" fn option_value()->u8{match try_value(){Option::Some(v)=>v,Option::None=>0u8,}}
export "C" fn early_var(let x:u8)->u8{var v:u8={return x;};v}
export "C" fn early_assign(let x:u8)->u8{var v:u8=0u8;v={return x;};v}
export "C" fn early_range(let x:u8)->u8{for i in 0u8..{return x;} {} 0u8}
fn identity(copy x:u8)->u8{x}
export "C" fn early(let x:u8)->u8{identity({return x;})}
export "C" fn early_sum(let x:u8)->u8{x+{return x;}}
fn zero_secret(let d:cap Declassify,let x:[u8;0]@enclave)->[u8;0]{declassify(x,d)}
enum Flag { Off, On }
export "C" fn equal_flags()->bool{Flag::Off==Flag::Off && Flag::On!=Flag::Off && !(Flag::On==Flag::Off)}
repr(C) struct Pair {pub x:u64,pub y:u64}
repr(C) struct Packet {pub pair:Pair,pub bytes:[u8;8]}
repr(u8) enum Color { Red, Blue }
enum Data { Empty, Value(u8,u64) }
const MAGIC:[u8;2]=b"AB";
extern "C" cap(Crypto) {
 fn foreign_stack(let a:u64,let b:u64,let c:u64,let d:u64,let e:u64,let f:u64,let g:u64,let h:u64,let s0:u64,let s1:u32,let s2:u16,let s3:u8,let s4:bool)->bool;
 fn foreign_bool(let s:Slice[u8],inout b:bool)->bool;
 fn foreign_enum(inout e:Color)->Color;
}
export "C" fn import_bool(let s:Slice[u8],inout b:bool,let c:cap Crypto)->bool{foreign_bool(s,inout b)}
export "C" fn import_enum(inout e:Color,let c:cap Crypto)->Color{foreign_enum(inout e)}
export "C" fn many(let s:Slice[u8],inout d:MutSlice[u8],inout n:u64,let p:Packet,inout q:Pair,let b:bool,let x:u8,let y:u16,let c:cap Crypto)->u64{
 var tmp:Pair=p.pair;
 tmp.x=tmp.x+1;
 q.x=tmp.x;
 n=n+(x as u64)+(y as u64)+(b as u64);
 if s.len>0 && d.len>0 {d[0]=s[0];}
 n
}
struct Boxed[T] { marker:u8, value:T }
fn boxed[T](copy v:T)->Boxed[T]{Boxed { marker:1u8,value:v }}
fn bump(inout x:u64){x=x+1;}
export "C" fn generic_val(let x:u64)->u64{
 var value:Boxed[u64]=boxed(x);
 bump(inout value.value);
 match value {Boxed {marker:m,value:v}=>v+(m as u64),}
}
export "C" fn code(let x:u8)->u8{match x {1u8=>9u8,_=>3u8,}}
export "C" fn checked_diff(let x:i32,let y:i32)->i32{match checked_sub_i32(x,y){Option::Some(v)=>v,Option::None=>5i32,}}
export "C" fn product(let x:i64,let y:i64)->i64{x*y}
export "C" fn invert8(let x:u8)->u8{!x}
export "C" fn invert16(let x:u16)->u16{!x}
export "C" fn invert32(let x:u32)->u32{!x}
export "C" fn quotient32(let x:i32,let y:i32)->i32{x/y}
export "C" fn remainder_val(let x:i32,let y:i32)->i32{x%y}
export "C" fn bits(let x:u64)->u16{wrapping_cast_u64_to_u16(bitcast_i64_to_u64(bitcast_u64_to_i64(x)))}
export "C" fn view(let s:Slice[u8],inout d:MutSlice[u8])->usize{s.len+d.len}
export "C" fn valid(let b:bool)->bool{b}
export "C" fn color(let e:Color)->Color{e}
export "C" fn pointer(inout n:u64){}
export "C" fn packet(let p:Packet){}
export "C" fn words(let s:Slice[u64])->usize{s.len}
export "C" fn inc(let a:u8)->u8{a+1u8}
export "C" fn divide(let a:i64,let b:i64)->i64{a/b}
export "C" fn neg(let a:i64)->i64{-a}
export "C" fn shift(let a:u8,let n:u8)->u8{a<<n}
export "C" fn narrow(let a:u32)->u8{a as u8}
export "C" fn signed_val(let a:u64)->i64{a as i64}
export "C" fn unsigned_val(let a:i64)->u64{a as u64}
export "C" fn index_at(let i:usize)->u8{MAGIC[i]}
export "C" fn sub(let s:Slice[u8],let a:usize,let b:usize)->usize{s[a..b].len}
export "C" fn big()->u8{var buf:[u8;70000]=[0u8;70000];buf[0]=7u8;buf[69999]=9u8;buf[0]+buf[69999]}
export "C" fn fetch(let s:Slice[u8]@dma_shared,inout d:MutSlice[u8]){copy_from_dma(s,inout d);}
export "C" fn send_bytes(let s:Slice[u8],inout d:MutSlice[u8]@dma_shared){copy_to_dma(s,inout d);}
export "C" fn rounds(let a:usize,let b:usize)->usize{div_ceil_usize(a,b)}
export "C" fn borrow_out(let a:u64,let b:u64,inout borrow:bool)->u64{overflowing_sub_u64(a,b,inout borrow)}
fn opt(copy x:u8)->Option[u8]{let y:u8=checked_add_u8(x,1u8)?;checked_mul_u8(y,2u8)}
export "C" fn optional(let x:u8)->u8{match opt(x){Option::Some(v)=>v,Option::None=>99u8,}}
fn get(copy x:u8)->Result[u8,u16]{if x==0u8{return Result::Err(42u16);} Result::Ok(x)}
fn wider(copy x:u8)->Result[u64,u16]{let v:u8=get(x)?;Result::Ok(v as u64)}
export "C" fn result_val(let x:u8)->u64{match wider(x){Result::Ok(v)=>v,Result::Err(e)=>e as u64,}}
export "C" fn payload(let x:u8)->u64{let a:Data=Data::Value(x,42u64);match a{Data::Empty=>0u64,Data::Value(b,n)=>n+(b as u64),}}
export "C" fn iterations(let a:usize,let b:usize)->usize{
 var n:usize=0;
 for i in a..b {if i==2{continue;}n=n+i;}
 while n<2{n=n+1;}
 loop {n=n+1;break;}
 n
}
export "C" fn byte_ops(let x:u32)->u32{
 let be:[u8;4]=to_be_bytes_u32(x);
 let le:[u8;4]=to_le_bytes_u32(x);
 if from_le_bytes_u32(le)!=from_be_bytes_u32(be){return 0u32;}
 from_le_bytes_u32(be)
}
export "C" fn wrap(let x:u8)->u8{wrapping_sub_u8(wrapping_add_u8(x,2u8),1u8)}
export "C" fn literal()->u8{let a:[u8;3]=b"abc";a[1]}
export "C" fn short_call(let x:bool)->bool{x || (MAGIC[3]==0u8)}
"#;
const DRIVER: &str = r#"
#include "sample.h"
#include <assert.h>
#include <unistd.h>
#include <sys/wait.h>
#include <signal.h>
#include <string.h>
static int mode;
bool foreign_stack(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h,
                   uint64_t s0,uint32_t s1,uint16_t s2,uint8_t s3,bool s4){
 return a==1 && b==2 && c==3 && d==4 && e==5 && f==6 && g==7 && h==8 &&
        s0==9000000000ULL && s1==4000000000U && s2==60000 && s3==250 && s4;
}
uint8_t foreign_bool(const uint8_t *s,size_t len,uint8_t *b){
 if(!len && s!=(const uint8_t*)1) return 0;
 *b=mode==2?2:1; return mode==1?2:1;
}
Color foreign_enum(Color *e){*e=mode==2?2:1;return mode==1?2:1;}
#define STR2(x) #x
#define STR(x) STR2(x)
extern uint8_t raw_bool(uint8_t) __asm__(STR(__USER_LABEL_PREFIX__) "valid");
#define TRAPS(expr) do {pid_t pid=fork();assert(pid>=0);if(pid==0){(void)(expr);_exit(0);}int status;assert(waitpid(pid,&status,0)==pid);assert(WIFSIGNALED(status));assert(WTERMSIG(status)==SIGILL || WTERMSIG(status)==SIGTRAP);}while(0)
int main(void){
 assert(neg8()==-1 && neg16()==-1 && id8(-42)==-42 && id16(-300)==-300);
 assert(add8(100,100)==999 && add8(-1,1)==0 && sub8(0,1)==-1 && mul16(200,200)==99999);
 TRAPS(sum8(100,100));
 volatile uint64_t guard=123456789;
 assert(packed_args(1,2,3,4,5,6,7,8,9000000000ULL,4000000000U,60000,250,true));
 assert(guard==123456789);
 assert(call_packed());
 assert(approved(99)==1);
 assert(block_value()==1 && option_value()==1);
 assert(early_range(42)==42 && early_var(43)==43 && early_assign(44)==44);
 uint8_t buf[8]={42,43},dst[8]={0};
 uint64_t n=4;Packet p={{3,2},{0}};Pair q={0};bool b=false;Color e=0;
 assert(many(buf,2,dst,2,&n,&p,&q,true,250,60000)==60255);
 assert(n==60255 && p.pair.x==3 && q.x==4 && dst[0]==42);
 assert(early(8)==8 && early_sum(9)==9);
 assert(generic_val(9)==11 && code(1)==9 && code(0)==3);
 assert(checked_diff(INT32_MIN,1)==5 && checked_diff(0,1)==-1);
 assert(invert8(1)==254 && invert16(1)==65534 && invert32(1)==UINT32_MAX-1);
 assert(quotient32(-5,2)==-2);
 TRAPS(quotient32(INT32_MIN,-1));TRAPS(quotient32(1,0));TRAPS(remainder_val(1,0));
 assert(product(-4,3)==-12 && remainder_val(-5,2)==-1 && bits(UINT64_MAX)==65535);
 TRAPS(product(INT64_MAX,2));TRAPS(remainder_val(INT32_MIN,-1));
 TRAPS(many(buf,2,dst,2,&p.pair.x,&p,&q,true,1,2));
 assert(view(NULL,0,NULL,0)==0 && view(buf,2,buf+2,2)==4);
 assert(view(buf+1,0,buf,2)==2 && view(buf,2,buf+1,0)==2);
 assert(import_bool(NULL,0,&b) && b);
 assert(import_bool((void*)17,0,&b));
 assert(import_enum(&e)==1 && e==1);
 assert(equal_flags());assert(valid(true) && color(Color_Blue)==1);
 assert(inc(4)==5 && divide(-12,3)==-4 && neg(2)==-2 && shift(1,7)==128);
 assert(narrow(255)==255 && index_at(0)==65 && literal()==98 && short_call(true));
 assert(sub(buf,4,1,3)==2 && big()==16);
 fetch(buf,2,dst,2);assert(dst[1]==43);dst[1]=0;send_bytes(buf,2,dst,2);assert(dst[1]==43);
 assert(rounds(SIZE_MAX,2)==SIZE_MAX/2+1 && rounds(0,2)==0);
 assert(borrow_out(0,1,&b)==UINT64_MAX && b);
 assert(optional(4)==10 && optional(255)==99 && optional(127)==99);
 assert(result_val(0)==42 && result_val(3)==3 && payload(3)==45);
 assert(iterations(0,5)==9 && iterations(8,3)==3);
 assert(byte_ops(0x12345678)==0x78563412 && wrap(255)==0);
 TRAPS(packet(NULL));TRAPS(pointer(NULL));TRAPS(pointer((uint64_t*)((char*)&n+1)));
 TRAPS(view(NULL,1,dst,2));TRAPS(view(buf,3,buf+2,1));TRAPS(words((void*)1,0));
 TRAPS(words(&n,SIZE_MAX));TRAPS(words((void*)(UINTPTR_MAX-7),1));
 TRAPS(raw_bool(2));TRAPS(color(2));TRAPS(import_enum(&(Color){2}));
 uint8_t invalid=2;TRAPS(import_bool(NULL,0,(bool*)&invalid));
 mode=1;TRAPS(import_bool(NULL,0,&b));TRAPS(import_enum(&e));
 mode=2;TRAPS(import_bool(NULL,0,&b));TRAPS(import_enum(&e));
 TRAPS(inc(255));TRAPS(divide(INT64_MIN,-1));TRAPS(divide(1,0));TRAPS(neg(INT64_MIN));
 TRAPS(shift(1,8));TRAPS(narrow(256));TRAPS(signed_val(UINT64_MAX));TRAPS(unsigned_val(-1));
 TRAPS(index_at(2));TRAPS(sub(buf,2,2,1));TRAPS(sub(buf,2,0,3));TRAPS(short_call(false));
 TRAPS(fetch(buf,2,dst,1));TRAPS(rounds(1,0));
 return 0;
}
"#;
pub(super) fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
pub(super) fn cli() -> &'static PathBuf {
    static CLI: OnceLock<PathBuf> = OnceLock::new();
    CLI.get_or_init(|| {
        let mut cargo = Command::new(env!("CARGO"));
        cargo.args(["build", "--offline", "-p", "silexc"]);
        if !cfg!(debug_assertions) {
            cargo.arg("--release");
        }
        run(&mut cargo);
        let exe = std::env::current_exe().unwrap();
        exe.parent().unwrap().parent().unwrap().join("silexc")
    })
}
pub(super) fn build(name: &str, args: &[&str]) -> PathBuf {
    let cli = cli();
    let dir = std::env::temp_dir().join(format!("silex-m4-{name}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("silex.toml"), POLICY).unwrap();
    fs::write(dir.join("sample.sx"), SOURCE).unwrap();
    run(Command::new(cli)
        .current_dir(&dir)
        .args(["build", "sample.sx", PROFILE])
        .args(args));
    dir
}
#[test]
fn cross_target() {
    let dir = build(
        "elf",
        &[
            "--target=x86_64-unknown-linux-gnu",
            "--out",
            "linux",
            "--emit=obj,lib",
        ],
    );
    let out = dir.join("linux");
    let second = build(
        "repeat",
        &[
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out=second",
            "--emit=obj,lib",
        ],
    );
    for file in ["sample.o", "libsample.a"] {
        assert_eq!(
            fs::read(out.join(file)).unwrap(),
            fs::read(second.join("second").join(file)).unwrap()
        );
    }
    fs::remove_dir_all(second).unwrap();
    assert!(
        fs::read(out.join("sample.o"))
            .unwrap()
            .starts_with(b"\x7fELF")
    );
    assert!(
        fs::read(out.join("libsample.a"))
            .unwrap()
            .starts_with(b"!<arch>\n")
    );
    assert!(!out.join("sample.h").exists());
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn native_c_abi() {
    let dir = build("native", &[]);
    let caps = fs::read_to_string(dir.join("sample.caps.json")).unwrap();
    assert!(caps.contains("\"many\": [\"Crypto\"]"));
    assert!(caps.contains("\"schema_version\": 1"));
    fs::write(dir.join("driver.c"), DRIVER).unwrap();
    let cc = || {
        let mut cmd = Command::new("cc");
        cmd.current_dir(&dir).args(["-Wall", "-Werror", "-std=c99"]);
        cmd
    };
    run(cc().args(["-x", "c", "-fsyntax-only", "sample.h"]));
    run(cc().args(["-O2", "driver.c", "libsample.a", "-o", "driver"]));
    run(Command::new(dir.join("driver")).current_dir(&dir));
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn macho_object_has_no_platform_warning() {
    let dir = build("macho-warn", &["--emit=obj,header"]);
    let driver = dir.join("tiny.c");
    fs::write(
        &driver,
        "#include \"sample.h\"\nbool foreign_stack(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h,uint64_t s0,uint32_t s1,uint16_t s2,uint8_t s3,bool s4){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)s0;(void)s1;(void)s2;(void)s3;(void)s4;return true;}\nuint8_t foreign_bool(const uint8_t *s,size_t len,uint8_t *b){(void)s;(void)len;*b=1;return 1;}\nColor foreign_enum(Color *e){*e=1;return 1;}\nint main(void){return inc(4)==5?0:1;}\n",
    )
    .unwrap();
    let out = Command::new("clang")
        .current_dir(&dir)
        .args(["tiny.c", "sample.o", "-o", "tiny"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "clang failed: {}\n{stderr}",
        out.status
    );
    assert!(
        !stderr.contains("no platform load command found"),
        "unexpected macOS ld platform warning: {stderr}"
    );
    run(Command::new(dir.join("tiny")).current_dir(&dir));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn arena_native() {
    let dir = std::env::temp_dir().join(format!("silex-arena-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[policy]\ncapabilities = [\"Alloc\",\"Declassify\"]\n",
    )
    .unwrap();
    fs::write(dir.join("sample.sx"),r#"
module sample
fn reset(inout a:Arena[4096]@enclave){arena_reset(inout a);}
fn used(let a:Arena[4096]@enclave)->usize@enclave {arena_used(a)}
fn check_alloc(let c:cap Alloc){}
export "C" fn allocation_error(let n:usize)->AllocErr{
 var a:Arena[9]=Arena::new();
 let r:Result[MutSlice[u64],AllocErr]=arena_alloc(inout a,n);
 match r {Err(e)=>e,Ok(_)=>AllocErr::OutOfMemory}
}
export "C" fn reset_as_bool()->bool{
 var a:Arena[8]=Arena::new();
 match arena_alloc(inout a,1){Ok(b)=>{b[0]=7u8;},Err(_)=>return false}
 arena_reset(inout a);
 let r:Result[MutSlice[bool],AllocErr]=arena_alloc(inout a,1);
 match r {Ok(c)=>{if c[0]{return false;} c[0]==false},Err(_)=>false}
}
export "C" fn empty_at_end()->bool{
 var a:Arena[9]=Arena::new();
 match arena_alloc(inout a,9){Err(_)=>return false,Ok(_)=>{}}
 let r:Result[MutSlice[u64],AllocErr]=arena_alloc(inout a,0);
 match r {Err(_)=>false,Ok(b)=>b.len==0 && arena_used(a)==9}
}
export "C" fn granted(let c:cap Alloc){check_alloc(c);}
fn check(inout a:Arena[4096]@enclave,let n:usize)->bool@enclave{
 let r=arena_alloc(inout a,1);
 match r {Ok(b)=>{b[0]=77;},Err(_)=>return false}
 let words:Result[MutSlice[u64]@enclave,AllocErr]=arena_alloc(inout a,2);
 match words {Ok(w)=>{w[1]=123456789;if w[1]!=123456789 {return false;}},Err(_)=>return false}
 if used(a)!=24 || arena_remaining(a)!=4072 {return false;}
 let big:Result[MutSlice[u64]@enclave,AllocErr]=arena_alloc(inout a,n);
 match big {Err(e)=>{if e!=AllocErr::Overflow{return false;}},Ok(_)=>return false}
 match arena_alloc(inout a,n){Err(AllocErr::Overflow)=>{},_=>return false}
 match arena_alloc(inout a,4096){Err(e)=>{if e!=AllocErr::OutOfMemory{return false;}},Ok(_)=>return false}
 if used(a)!=24{return false;}
 reset(inout a);
 if used(a)!=0{return false;}
 match arena_alloc(inout a,4096){Ok(b)=>{if b[0]!=0||b[16]!=0{return false;}b[4095]=99;},Err(_)=>return false}
 match arena_alloc(inout a,0){Ok(b)=>{if b.len!=0{return false;}},Err(_)=>return false}
 arena_reset(inout a);
 match arena_alloc(inout a,4096){Ok(b)=>b[4095]==0,Err(_)=>false}
}
export "C" fn exercise(let d:cap Declassify,let n:usize)->bool{
 var a:Arena[4096]@enclave=Arena::new();
 declassify(check(inout a,n),d)
}
fn attempt(let n:usize)->Result[u8,AllocErr]@enclave{
 var a:Arena[8]@enclave=Arena::new();
 let b=arena_alloc(inout a,n)?;
 b[0]=42;
 Result::Ok(b[0])
}
export "C" fn exits(let d:cap Declassify,let n:usize)->u8{
 var outer:Arena[11]@enclave=Arena::new();
 for i in 0usize..2usize {var inner:Arena[9]@enclave=Arena::new();if i==0{continue;}break;}
 let code=match attempt(n){Ok(x)=>x,Err(_)=>1u8};
 return declassify(code,d);
}
"#).unwrap();
    run(Command::new(cli())
        .current_dir(&dir)
        .args(["build", "sample.sx", PROFILE]));
    let caps = fs::read_to_string(dir.join("sample.caps.json")).unwrap();
    assert!(caps.contains(r#""granted": ["Alloc"]"#));
    assert!(
        fs::read_to_string(dir.join("sample.h"))
            .unwrap()
            .contains("/* cap: Alloc */")
    );
    fs::write(
        dir.join("driver.c"),
        r#"
#include "sample.h"
#include <assert.h>
int main(void){
 granted();
 assert(sizeof(AllocErr)==1 && AllocErr_OutOfMemory==0 && AllocErr_Overflow==1);
 assert(allocation_error(2)==AllocErr_OutOfMemory);
 assert(allocation_error(SIZE_MAX)==AllocErr_Overflow);
 assert(empty_at_end());
 assert(reset_as_bool());
 assert(exercise(SIZE_MAX));
 assert(exits(1)==42 && exits(9)==1);
}
"#,
    )
    .unwrap();
    run(Command::new("cc")
        .current_dir(&dir)
        .args(["driver.c", "libsample.a", "-o", "driver"]));
    run(Command::new(dir.join("driver")).current_dir(&dir));
    let output = Command::new("objdump")
        .current_dir(&dir)
        .args(["-d", "sample.o"])
        .output()
        .unwrap();
    let asm = String::from_utf8_lossy(&output.stdout);
    if PROFILE == "--release" {
        assert!(output.status.success());
        fs::remove_dir_all(dir).unwrap();
        return;
    }
    let count = if cfg!(target_arch = "aarch64") {
        asm.matches("stlrb").count()
    } else {
        asm.matches("xchg").count() + asm.matches("mfence").count()
    };
    assert!(output.status.success() && count >= 7, "{asm}");
    fs::remove_dir_all(dir).unwrap();
}
