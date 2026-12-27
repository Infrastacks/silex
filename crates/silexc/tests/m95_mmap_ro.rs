#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use wasi::temp;

use std::{
    fs,
    os::unix::fs::{FileExt, symlink},
    process::Command,
};
const RO: &str = r#""Fs[ReadOnly, Root(\"/\")]""#;
fn reject(src: &str, code: &str) {
    let d = temp();
    d.grant(&format!(r#"{RO},"Thread""#));
    d.source(&src.replace("MAP", r#"MmapRo[Root("/")]"#));
    d.run(&["check", "m.sx"], "", Some(code));
}
#[test]
fn views() {
    reject(
        "fn f(sink m:MAP)->u8 {let s=mmap_as_slice(m);let _=mmap_close(sink m);s[0]}",
        "E0204",
    );
    reject(
        "fn f(sink m:MAP)->u8 {mmap_as_slice(m)[{let _=mmap_close(sink m);0usize}]}",
        "E0204",
    );
    for body in [
        "let s=mmap_as_slice(m);let sub=s[1..3];let _=mmap_close(sink m);sub[0]",
        "let s=mmap_as_slice(m);while b {let x=s[0];let _=mmap_close(sink m);}0u8",
        "let v=V{buf:mmap_as_slice(m)};let _=mmap_close(sink m);v.buf[0]",
    ] {
        reject(
            &format!("@scoped struct V{{buf:Slice[u8]}} fn f(sink m:MAP,let b:bool)->u8{{{body}}}"),
            "E0204",
        );
    }
}
#[test]
fn same_call() {
    reject(
        "fn g(let s:Slice[u8],let c:Result[(),i32]){} fn f(sink m:MAP){g(mmap_as_slice(m),mmap_close(sink m));}",
        "E0203",
    );
}
#[test]
fn temporary() {
    reject(
        "fn make_map()->MAP{trap()} fn f(){let v=mmap_as_slice(make_map());}",
        "E0207",
    );
}
#[test]
fn ownership() {
    for (src, code) in [
        ("fn f(let m:MAP)->Slice[u8]{mmap_as_slice(m)}", "E0201"),
        (
            "struct V{buf:Slice[u8]} fn f(let m:MAP){let v=V{buf:mmap_as_slice(m)};}",
            "E0201",
        ),
        (
            "fn w(let s:Slice[u8]){} fn f(let t:cap Thread,let m:MAP){let h=thread_spawn(t,w,mmap_as_slice(m));thread_join(sink h);}",
            "E0202",
        ),
        (
            r#"fn f(sink m:MAP)->MmapRo[Root("/other")]{sink m}"#,
            "E0510",
        ),
        ("fn f(sink m:MAP){}", "E0301"),
        (
            "fn f(sink m:MAP,let b:bool){if b{return;}let _=mmap_close(sink m);}",
            "E0301",
        ),
        (
            "fn f(sink m:MAP,let r:Result[(),i32])->Result[(),i32]{let _=r?;mmap_close(sink m)}",
            "E0301",
        ),
        (
            "fn f(sink m:MAP){let _=mmap_close(sink m);let _=mmap_close(sink m);}",
            "E0302",
        ),
        ("fn f(copy m:MAP){}", "E0213"),
        ("fn f(let m:MAP@enclave){}", "E0401"),
        (r#"export "C" fn f(let m:MAP){}"#, "E0601"),
        (r#"export "C" fn f()->MAP{trap()}"#, "E0601"),
        (
            "fn w(sink m:MAP){let _=mmap_close(sink m);} fn f(let t:cap Thread,sink m:MAP){let h=thread_spawn(t,w,sink m);thread_join(sink h);}",
            "E0202",
        ),
    ] {
        reject(src, code);
    }
}
#[test]
fn grants() {
    let d = temp();
    reject(r#"fn f(let m:cap MmapRo[Root("/")]){}"#, "E0509");
    d.grant("");
    d.source(r#"fn f(let m:MmapRo[Root("/")]){}"#);
    d.run(&["check", "m.sx"], "", Some("E0503"));
    d.grant(wasi::RW);
    d.source(r#"fn f(sink h:FileHandle[ReadWrite,Root("/")]){let r=fs_mmap_ro(sink h,1usize);}"#);
    d.run(&["check", "m.sx"], "", Some("E0510"));
}
#[test]
fn targets() {
    reject("kernel fn k(let m:MAP){}", "E0604");
    let d = temp();
    d.grant(RO);
    d.source(r#"fn f(sink m:MmapRo[Root("/")]){let _=mmap_close(sink m);}"#);
    for target in [
        "riscv32imac-unknown-none-elf",
        "thumbv7em-none-eabihf",
        "wasm32-wasip1",
        "x86_64-unknown-none-elf",
    ] {
        d.run(&["build", "m.sx", "--emit=obj"], target, Some("E0604"));
    }
    d.source(r#"fn f(let m:MmapRo[Root("/")]){}"#);
    d.run(
        &["build", "m.sx", "--release", "--emit=obj", "--freestanding"],
        "",
        Some("E0604"),
    );
}

const PROGRAM: &str = r#"
fn dot(let w:Slice[u8])->i32{
 let b=[2i8;16];
 simd_dot_q4x16(w,0usize,simd_load_i8x16(b[..],0usize),0i32)
}
fn inspect(let m:MmapRo[Root("ROOT")])->i32{
 let s=mmap_as_slice(m);
 if s.len==2147487744usize {
    if s[0]==17u8 && s[2147487743usize]==91u8 {return 42i32;}
    return 89i32;
 }
 if s.len==8usize && s[0]==153u8 && dot(s)==32i32{return 42i32;}
 88i32
}
fn main(sink root:RootCap)->i32 {
 let fs:cap Fs[ReadOnly,Root("ROOT")]=cap_fs(root);
 let path=b"data";
 let r=fs_open(fs,path[..],FS_OPEN_READ);
 let h=match sink r{Ok(x)=>sink x,Err(_)=>return 77i32};
 let mapped=fs_mmap_ro(sink h,LIMITusize);
 let m=match sink mapped{Ok(x)=>sink x,Err(e)=>return e};
 let status=inspect(m);
 match mmap_close(sink m){Ok(_)=>status,Err(_)=>99i32}
}
"#;
#[test]
fn snapshots() {
    let d = temp();
    let root = d.0.canonicalize().unwrap();
    let root = root.to_str().unwrap();
    let grant = format!(r#"Fs[ReadOnly, Root("{root}")]"#);
    d.grant(&format!(r#""Sandbox",{grant:?}"#));
    let path = d.0.join("data");
    let run = |code| {
        let o = Command::new(d.0.join("out/m")).output().unwrap();
        assert_eq!(o.status.code(), Some(code), "{o:?}");
    };
    for limit in [4_294_967_296_u64, 0, 7, 4_294_967_297] {
        d.source(
            &PROGRAM
                .replace("ROOT", root)
                .replace("LIMIT", &limit.to_string()),
        );
        format_and_check(&d);
        for backend in ["--dev", "--release"] {
            d.run(
                &[
                    "build",
                    "m.sx",
                    backend,
                    "--emit=exe",
                    "--out",
                    "out",
                    "--no-cache",
                ],
                "",
                None,
            );
            fs::write(&path, [0x99; 8]).unwrap();
            if limit != 4_294_967_296 {
                run(if limit == 7 { 27 } else { 22 });
                continue;
            }
            run(42);
            fs::write(&path, []).unwrap();
            run(22);
            let f = fs::File::create(&path).unwrap();
            f.write_all_at(&[17], 0).unwrap();
            f.write_all_at(&[91], 2_147_487_743).unwrap();
            drop(f);
            run(42);
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            run(77);
            fs::remove_dir(&path).unwrap();
            symlink("m.sx", &path).unwrap();
            run(77);
            fs::remove_file(&path).unwrap();
        }
    }
}

#[test]
fn dependency_grants() {
    let d = temp();
    let vendor = d.0.join("vendor/b");
    fs::create_dir_all(&vendor).unwrap();
    let handle = r#"MmapRo[Root("/")]"#;
    d.source(&format!(
        "import b.lib {{pass}}; fn f(sink m:{handle})->{handle}{{pass(sink m)}}"
    ));
    fs::write(
        vendor.join("lib.sx"),
        format!("module b.lib pub fn pass(sink m:{handle})->{handle}{{sink m}}"),
    )
    .unwrap();
    let ro = RO;
    for (own, edge) in [("", ro), (ro, ""), (ro, ro)] {
        fs::write(
            vendor.join("silex.toml"),
            format!("[policy]\ncapabilities=[{own}]"),
        )
        .unwrap();
        fs::write(d.0.join("silex.toml"),format!("[policy]\ncapabilities=[{ro}]\n[dependencies]\nb={{path=\"vendor/b\",capabilities=[{edge}]}}")).unwrap();
        assert!(
            Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&d.0)
                .args(["lock", "."])
                .status()
                .unwrap()
                .success()
        );
        d.run(
            &["build", "--locked", "--no-cache", "--emit=obj", "."],
            "",
            (own != edge).then_some("E0503"),
        );
    }
}

fn c_test(src: &str) {
    let d = temp();
    fs::write(d.0.join("probe.c"), src).unwrap();
    let status = Command::new("clang")
        .current_dir(&d.0)
        .args([
            "-std=c11",
            "-D_GNU_SOURCE",
            "-D_DARWIN_C_SOURCE",
            "-O2",
            "probe.c",
            "-o",
            "probe",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let out = Command::new(d.0.join("probe"))
        .current_dir(&d.0)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}
#[test]
fn snapshot_cleanup() {
    // Interpose only the snapshot functions. Change the real file between
    // fstat and pread, or immediately before the EOF probe.
    let (base, mapping) = silex_codegen_mlir::FS_RUNTIME
        .split_once("#define MMAP_RO_MAX_BYTES")
        .unwrap();
    c_test(
        &[
            base,
            r"
#include <assert.h>
#include <signal.h>
#include <sys/wait.h>
enum { OK, SHRINK, GROW, READ_ERR, PROBE_ERR, ALLOC_ERR, SEAL_ERR, CLOSE_ERR, UNMAP_ERR, STAT_ERR };
static int fault, reads, probes, maps, closed;
static ssize_t test_read(int fd, void *p, size_t n, off_t off) {
    assert(n <= 0x7ffff000);
    if (off == 4) {
        assert(n == 1);
        if (!probes++) { errno = EINTR; return -1; }
        if (fault == GROW) assert(ftruncate(fd,5)==0);
        if (fault == PROBE_ERR) { errno=EACCES; return -1; }
    } else {
        if (!reads++) { errno=EINTR; return -1; }
        if (fault == SHRINK) assert(ftruncate(fd,2)==0);
        if (fault == READ_ERR) { errno=EACCES; return -1; }
    }
    return pread(fd,p,n>2 ? 2 : n,off);
}
static void *allocate(size_t n, int prot, int flags, int fd) {
    assert(prot==(PROT_READ|PROT_WRITE) && flags==(MAP_PRIVATE|MAP_ANONYMOUS) && fd==-1);
    if (fault==ALLOC_ERR) {errno=ENOMEM;return MAP_FAILED;}
    maps++;
    return mmap(NULL,n,prot,flags,fd,0);
}
static int seal(void *p,size_t n,int prot) {
    assert(prot==PROT_READ && probes==2);
    if (fault==SEAL_ERR) {errno=EACCES;return -1;}
    return mprotect(p,n,prot);
}
static int release(void *p,size_t n) {
    if (fault==UNMAP_ERR) return -1;
    maps--;
    return munmap(p,n);
}
static int finish(int fd) {
    closed++;
    assert(close(fd)==0);
    if (fault==CLOSE_ERR) {errno=EIO;return -1;}
    return 0;
}
#define pread test_read
#define mmap(a,n,p,f,d,o) allocate(n,p,f,d)
#define mprotect seal
#define munmap release
#define close finish
#define fstat(fd,st) (fault==STAT_ERR ? (errno=EACCES,-1) : fstat(fd,st))
#define MMAP_RO_MAX_BYTES",
            mapping,
            r#"
#undef close
static int count(void) {
    int n=0;
    for(int i=0;i<256;i++) n+=fcntl(i,F_GETFD)>=0;
    return n;
}
static void protected_write(int sig) { _exit(sig==SIGBUS || sig==SIGSEGV ? 0 : 1); }
int main(void) {
    int before=count();
    uint64_t p=1;
    size_t len=1;
    for(int i=-1;i<3;i++) {
        assert(__silex_fs_mmap_ro(i,4,&p,&len)==9 && !p && !len);
        assert(__silex_fs_mmap_ro(i,4,NULL,NULL)==9 && !closed);
    }
    assert(__silex_fs_mmap_close(0,1)==22 && __silex_fs_mmap_close(1,0)==22);
    const int errors[]={0,5,5,13,13,12,13,5,0,13,22,22,22,22,27,22,22};
    for(int repeat=0;repeat<8;repeat++) for(fault=0;fault<17;fault++) {
        int fd=fault==16 ? open(".",O_RDONLY) : open("data",O_CREAT|O_TRUNC|O_RDWR,0600);
        assert(fd>=3 && fd<256);
        if(fault!=15 && fault!=16) assert(write(fd,"abcd",4)==4);
        reads=probes=closed=0;
        p=len=1;
        size_t max=fault==12?0:fault==13?4294967297ULL:fault==14?3:4;
        int result=__silex_fs_mmap_ro(fd,max,fault==10?NULL:&p,fault==11?NULL:&len);
        assert(result==errors[fault] && closed==1 && fcntl(fd,F_GETFD)==-1 && errno==EBADF);
        if(result) {
            assert((fault==10 || !p) && (fault==11 || !len));
        } else {
            assert(p && len==4 && maps==1 && probes==2);
            assert(truncate("data",0)==0 && memcmp((void *)(uintptr_t)p,"abcd",4)==0);
            if(!repeat) {
                pid_t child=fork(); assert(child>=0);
                if(!child) {
                    if(fault==UNMAP_ERR) {__silex_fs_mmap_close(p,len);_exit(2);}
                    signal(SIGBUS,protected_write);signal(SIGSEGV,protected_write);
                    *(volatile char *)(uintptr_t)p=0; _exit(3);
                }
                int status;
                assert(waitpid(child,&status,0)==child && WIFEXITED(status));
                assert(WEXITSTATUS(status)==(fault==UNMAP_ERR?126:0));
            }
            int old=fault; fault=OK;
            assert(__silex_fs_mmap_close(p,len)==0);
            fault=old;
        }
        assert(!maps && count()==before);
    }
}
"#,
        ]
        .concat(),
    );
}

// Compile the actual filter builder for both architectures. Interpret its
// classic BPF instructions without requiring a Linux kernel on the test host.
#[test]
fn seccomp_filter() {
    let source = silex_codegen_mlir::SANDBOX_RUNTIME;
    let start = source
        .find("#ifdef __x86_64__\nSTUB(install_filter")
        .unwrap();
    let end = source.find("// Fixed Landlock ABI").unwrap();
    for (arch, map, protect) in [("1", 9, 10), ("0", 222, 226)] {
        let builder = source[start..end].replace("#ifdef __x86_64__", &format!("#if {arch}"));
        c_test(
            &[
                r"
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#define STUB(name,nr)
enum { SX_EPERM=1, SX_E2BIG=7, AUDIT_ARCH_X86_64=1, AUDIT_ARCH_AARCH64=2,
       SECCOMP_RET_ERRNO=0x50000, SECCOMP_RET_ALLOW=0x7fff0000,
       SECCOMP_SET_MODE_FILTER=1, SECCOMP_FILTER_FLAG_TSYNC=1,
       BPF_LD=0, BPF_W=0, BPF_ABS=32, BPF_JMP=5, BPF_JEQ=16, BPF_K=0,
       BPF_JSET=64, BPF_RET=6, BPF_ALU=4, BPF_AND=80 };
struct seccomp_data {int nr; unsigned arch; uint64_t ip,args[6];};
struct sock_filter {unsigned short code; unsigned char jt,jf; unsigned k;};
struct sock_fprog {unsigned short len; struct sock_filter *filter;};
#define BPF_STMT(op,k) {op,0,0,k}
#define BPF_JUMP(op,k,t,f) {op,t,f,k}
static struct sock_filter insns[128];
static unsigned count;
static int install_filter(int a,int b,long addr,int c) {
    struct sock_fprog *p=(void*)addr;
    count=p->len; assert(count<=128);
    memcpy(insns,p->filter,count*sizeof(insns[0]));
    return 0;
}
",
                &builder,
                r"
static unsigned run(int nr,uint64_t prot) {
    struct seccomp_data d={.nr=nr,.arch=ARCH,.args={0,0,prot}};
    unsigned acc=0;
    for(unsigned i=0;i<count;i++) {
        struct sock_filter x=insns[i];
        switch(x.code) {
        case BPF_LD|BPF_ABS: assert(x.k<=sizeof(d)-4); memcpy(&acc,(char*)&d+x.k,4);break;
        case BPF_JMP|BPF_JEQ: i+=acc==x.k?x.jt:x.jf;break;
        case BPF_JMP|BPF_JSET: i+=(acc&x.k)?x.jt:x.jf;break;
        case BPF_RET: return x.k;
        default: assert(0);
        }
    }
    assert(0);
}
int main(void){
    for(int flags=0;flags<4;flags++){
        assert(!filter(flags&1,flags&2));
        assert(Map==MAP_NR && Protect==PROTECT_NR);
        for(int j=0;j<2;j++) for(int i=0;i<8;i++) for(int hi=0;hi<2;hi++){
            unsigned expected=(i&PROT_EXEC)?(SECCOMP_RET_ERRNO|EPERM):SECCOMP_RET_ALLOW;
            assert(run(j?Map:Protect,i|((uint64_t)hi<<32))==expected);
        }
        assert(run(core[0],PROT_EXEC)==SECCOMP_RET_ALLOW);
        assert(run(9999,0)==(SECCOMP_RET_ERRNO|EPERM));
    }
}
",
            ]
            .concat()
            .replace("MAP_NR", &map.to_string())
            .replace("PROTECT_NR", &protect.to_string()),
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
fn linux_seccomp() {
    c_test(
        &[
            silex_codegen_mlir::SANDBOX_RUNTIME,
            r"
#include <sys/syscall.h>
#include <assert.h>
int main(void) {
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    assert(!filter(1,1));
    int flags=MAP_PRIVATE|MAP_ANONYMOUS;
    void *p=mmap(NULL,4096,PROT_READ|PROT_WRITE,flags,-1,0);
    assert(p!=MAP_FAILED && !mprotect(p,4096,PROT_READ));
    for(unsigned long high=0;high<2;high++) {
        unsigned long prot=(high<<32)|PROT_READ|PROT_EXEC;
        assert(syscall(SYS_mmap,NULL,4096,prot,flags,-1,0)==-1 && errno==EPERM);
        assert(syscall(SYS_mprotect,p,4096,prot)==-1 && errno==EPERM);
    }
    assert(!munmap(p,4096));
}
",
        ]
        .concat(),
    );
}

#[test]
fn alias_roundtrip() {
    let d = temp();
    fs::write(
        d.0.join("silex.toml"),
        r#"[policy_aliases]
weights_root="/weights"
[policy]
capabilities=["Fs[ReadOnly, @weights_root]"]
"#,
    )
    .unwrap();
    d.source(r"fn load(sink h:FileHandle[ReadOnly,@weights_root])->Result[MmapRo[@weights_root],i32]{fs_mmap_ro(sink h,8usize)}
 fn consume(sink m:MmapRo[Root(@weights_root)])->Result[(),i32]{let s=mmap_as_slice(m);let n=s.len;mmap_close(sink m)}");
    format_and_check(&d);
    assert!(
        fs::read_to_string(d.0.join("m.sx"))
            .unwrap()
            .contains("@weights_root")
    );
    d.run(&["check", "m.sx"], "", None);
}

#[test]
fn verifier_rejects_forged_snapshot_operations() {
    use silex_codegen_mlir::native_verify::authorized_expected;
    use silex_diag::{DiagBag, FileId};
    use silex_ir::IrInst;
    use silex_typeck::intrinsics::FsOp;
    let mut diagnostics = DiagBag::new();
    let module = silex_parser::parse_module(FileId(0),r#"module m
fn load(sink h:FileHandle[ReadOnly,Root("/a")])->Result[MmapRo[Root("/a")],i32]{fs_mmap_ro(sink h,8usize)}
fn release(sink m:MmapRo[Root("/a")]){let _=mmap_close(sink m);}"#,&mut diagnostics).unwrap();
    let policy = silex_typeck::BuildPolicy::parse(
        &format!("[policy]\ncapabilities=[{RO}]"),
        FileId(1),
        &mut diagnostics,
    )
    .unwrap();
    let mut p = silex_typeck::check_package_for_target(
        &[("m.sx".into(), module)],
        policy,
        false,
        silex_ast::TargetLayout::default(),
        &mut diagnostics,
    )
    .unwrap()
    .pop()
    .unwrap();
    let ir = silex_ir::lower_program(&p, &mut diagnostics).unwrap();
    silex_ir::verify_ir(&ir).unwrap();
    let symbols = authorized_expected(&p, &ir).unwrap().externs;
    for op in [FsOp::MmapRo, FsOp::MmapClose] {
        assert!(symbols.contains(op.symbol()));
        for fault in 0..4 {
            let mut forged = ir.clone();
            let (mode, root, args) = forged
                .functions
                .iter_mut()
                .flat_map(|f| &mut f.blocks)
                .flat_map(|b| &mut b.insts)
                .find_map(|i| match &mut i.kind {
                    IrInst::Fs(k, silex_ast::CapKind::Fs { mode, root }, args) if *k == op => {
                        Some((mode, root, args))
                    }
                    _ => None,
                })
                .unwrap();
            match fault {
                0 => *mode = silex_ast::FsMode::ReadWrite,
                1 => args[0].space = silex_ir::MemorySpace::Enclave,
                2 => {
                    args.pop();
                }
                _ => {
                    *root = "/b".into();
                    assert!(authorized_expected(&p, &forged).is_err());
                    continue;
                }
            }
            assert!(silex_ir::verify_ir(&forged).is_err());
        }
    }
    p.package_policies
        .get_mut(&silex_typeck::PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(authorized_expected(&p, &ir).is_err());
}

fn format_and_check(d: &wasi::Temp) {
    for args in [&["fmt", "m.sx"][..], &["fmt", "--check", "m.sx"]] {
        assert!(
            Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&d.0)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
}
