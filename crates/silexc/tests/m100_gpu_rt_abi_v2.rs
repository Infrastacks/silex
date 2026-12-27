#![forbid(unsafe_code)]
use std::{fs, path::Path, process::Command};

fn run(c: &mut Command) {
    let output = c.output().unwrap();
    assert!(output.status.success(), "{c:?}: {output:?}");
}

fn harness(dir: &Path, name: &str, source: &str, standalone: bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let mut cc = Command::new("cc");
    cc.current_dir(dir)
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-I"])
        .arg(root.join("../../include"))
        .arg("-I")
        .arg(root.join("src"));
    if standalone {
        cc.arg(root.join("src/sim.c"));
    }
    run(cc.arg(format!("{name}.c")).args(["-o", name]));
    run(Command::new(dir.join(name)).current_dir(dir));
}

#[test]
fn compiler_and_runtime() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/m100-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[policy]\ncapabilities = [\"Gpu\"]\n",
    )
    .unwrap();
    let mut params = Vec::new();
    for (w, ty) in [
        (1, "u8"),
        (2, "u16"),
        (4, "u32"),
        (8, "u64"),
        (16, "v4f32"),
        (32, "v8f32"),
    ] {
        params.push(format!(
            "let x{w}:Slice[{ty}]@gpu,inout y{w}:MutSlice[{ty}]@gpu"
        ));
    }
    let source = format!(
        "module a\nkernel fn wide({},copy n:u64,let m:usize){{}}\n",
        params.join(",")
    );
    fs::write(dir.join("a.sx"), source + r"
kernel fn empty(){}
kernel fn warp(){var tile:[f32;32]@gpu_shared;let v=gpu_warp_shuffle_xor_f32(i32_to_f32(1i32),1u32);gpu_barrier();}
kernel fn mixed(){}
fn launch(let g:cap Gpu){gpu_launch(warp,1,32,g);gpu_launch(mixed,1,32,g);gpu_launch(mixed,1,64,g);}
").unwrap();
    let build = || {
        run(Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(["build", "a.sx", "--emit=ptx", "--no-cache", "--out", "."]));
    };
    build();
    let read = || {
        (
            fs::read(dir.join("a.ptx")).unwrap(),
            fs::read(dir.join("a.gpu.json")).unwrap(),
        )
    };
    let first = read();
    build();
    assert_eq!(read(), first);
    run(Command::new("python3").current_dir(&dir).args(["-c", r"
import json, hashlib, pathlib
ptx = pathlib.Path('a.ptx').read_bytes()
doc = json.loads(pathlib.Path('a.gpu.json').read_bytes())
args, tokens = [], []
for w in [1,2,4,8,16,32]:
    for prefix,mode in [('x','ro'),('y','rw')]:
        args.append(dict(name=prefix+str(w),kind='slice_'+mode,elem_bytes=w))
        tokens.append(mode+str(w))
for name in ['n','m']:
    args.append(dict(name=name,kind='scalar_u64',elem_bytes=0))
    tokens.append('u64')
def kernel(entry,req=0,maximum=1024,warp=False,shared=0):
    wide = entry=='wide'
    sig = ','.join(tokens) if wide else 'none'
    line = f'// silex.abi.v2 {entry} block={req}:{maximum}:{int(warp)} {sig}'
    text = ptx.decode()
    assert text.count('\n'+line+'\n.visible .entry '+entry+'(')==1
    params = text.split('.visible .entry '+entry+'(')[1].split(')')[0]
    words = 26 if wide else 0
    assert params == ', '.join('.param .u64 arg'+str(i) for i in range(words))
    return dict(entry=entry,abi_line=line,flattened_param_words=words,args=args if wide else [],
                static_shared_bytes=shared,required_block_x=req,max_block_x=maximum,requires_warp_multiple=warp)
assert b'.reqntid 32,1,1' in ptx
assert doc == dict(schema_version=2,ptx_sha256=hashlib.sha256(ptx).hexdigest(),
                   kernels=[kernel('wide'),kernel('empty'),kernel('warp',32,1024,True,128),kernel('mixed',0,64)]),doc
"]));
    harness(&dir, "protocol", PROTOCOL, true);
    harness(&dir, "slots", SLOTS, false);
    check_limits(&dir);
    fs::remove_dir_all(dir).unwrap();
}

fn check_limits(dir: &Path) {
    let check = |name: &str, params: &str, error: Option<&str>| {
        fs::write(
            dir.join("limit.sx"),
            format!("module limit kernel fn {name}({params}){{}}"),
        )
        .unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(dir)
            .args([
                "build",
                "limit.sx",
                "--emit=ptx",
                "--no-cache",
                "--out",
                ".",
                "--diag=json",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.success(), error.is_none(), "{output:?}");
        if let Some(message) = error {
            let diag = String::from_utf8_lossy(&output.stdout);
            assert!(
                diag.contains("E0605_CODEGEN_ERROR") && diag.contains(message),
                "{diag}"
            );
        }
    };
    for count in [64, 65] {
        let params = (0..count)
            .map(|n| format!("copy x{n}:u64"))
            .collect::<Vec<_>>()
            .join(",");
        check(
            "limit_words",
            &params,
            (count == 65).then_some("invalid GPU parameter word count"),
        );
    }
    check(&"x".repeat(256), "", None);
    let invalid = Some("invalid PTX entry name");
    check(&"x".repeat(257), "", invalid);
    check(&format!("{}_arg0", "x".repeat(251)), "", invalid);
}

const PROTOCOL: &str = r#"
#include "silex_gpu_rt.h"
#include <assert.h>
#include <stdio.h>
#include <pthread.h>
#include <string.h>
#define HEAD ".version 8.0\n.target sm_80\n"
#define SIG "// silex.abi.v2 k block=0:64:1 "
#define ENTRY ".visible .entry k("
#define TWO ".param .u64 arg0, .param .u64 arg1"
#define ZERO(h) assert(!(h).id && !(h).generation)
#define INVALID SILEX_GPU_ERR_INVALID_ARG
#define BAD SILEX_GPU_ERR_MODULE_INVALID
#define REJECT SILEX_GPU_ERR_LAUNCH_INVALID
#define UNSUP SILEX_GPU_ERR_UNSUPPORTED
#define PROT SILEX_GPU_ERR_PROTECTION_MISMATCH
#define STALE SILEX_GPU_ERR_STALE_HANDLE
static silex_gpu_session_t s;
static silex_gpu_stream_t t;
static silex_gpu_launch_desc_t d={1,1,1,32,1,1,0,0};

static silex_gpu_module_t load(const char *src) {
    silex_gpu_module_t m;
    assert(!silex_gpu_module_load(s,1,(const uint8_t*)src,strlen(src),&m));
    return m;
}
static silex_gpu_kernel_t get(silex_gpu_module_t m,const char *name) {
    silex_gpu_kernel_t k;
    assert(!silex_gpu_kernel_get(s,m,name,strlen(name),&k));
    return k;
}
static void malformed(const char *src) {
    silex_gpu_module_t m=load(src);
    silex_gpu_kernel_t k={1,2};
    assert(silex_gpu_kernel_get(s,m,"k",1,&k)==BAD);
    ZERO(k);
    assert(!silex_gpu_module_unload(s,m));
}
static void invalid_module(const char *src,uint64_t n) {
    silex_gpu_module_t m={1,2};
    assert(silex_gpu_module_load(s,1,(const uint8_t*)src,n,&m)==BAD);
    ZERO(m);
}
static void modules(void) {
    silex_gpu_module_t m={1,2};
    assert(silex_gpu_module_load(s,2,NULL,0,&m)==UNSUP);
    ZERO(m);
    invalid_module(NULL,1);
    invalid_module("",0);
    invalid_module("x",16777217);
    invalid_module(HEAD,sizeof(HEAD));
    invalid_module(".target sm_80\n",strlen(".target sm_80\n"));
    invalid_module(".version 8.0\n",strlen(".version 8.0\n"));
    const char decoy[]=HEAD "/*\n" SIG "none\n" ENTRY ")\n*/\n";
    invalid_module(decoy,sizeof(decoy)-1);
    malformed(HEAD SIG "none\n" ENTRY ")\n  " ENTRY ")\n");
    malformed(HEAD SIG "none\n" ENTRY ")\n\t.entry k()\n");
    malformed(HEAD ".weak .entry   k()\n" SIG "none\n" ENTRY ")\n");
    malformed(HEAD SIG "none\n" ENTRY ")\n.entry // name follows\n k()\n");
    malformed(HEAD SIG "none junk\n" ENTRY ")\n");
    malformed(HEAD SIG "u64 junk\n" ENTRY ".param .u64 arg0)\n");
    malformed(HEAD SIG "none\r\n" ENTRY ")\n");
    malformed(HEAD SIG "u64\n" ENTRY TWO ")\n");
    malformed(HEAD SIG "none\n" ENTRY ".param .u64 arg0)\n");
    malformed(HEAD SIG "u64\n" ENTRY ".param .u64 foo)\n");
    malformed(HEAD SIG "rw4\n" ENTRY ".param .u64 arg0, .param .u64 arg0)\n");
    malformed(HEAD "// silex.abi.v2 k block=00:64:0 none\n" ENTRY ")\n");
    malformed(HEAD "// silex.abi.v2 k block=65:64:0 none\n" ENTRY ")\n");
    malformed(HEAD "// silex.abi.v2 k block=0:64:2 none\n" ENTRY ")\n");
    malformed(HEAD "// silex.abi.v2 k block=33:64:1 none\n" ENTRY ")\n");
    malformed(HEAD "// silex.abi.v2 k block=0:16:1 none\n" ENTRY ")\n");
#define K2 "// silex.abi.v2 k2 block=0:64:0 none\n.visible .entry k2()\n"
    m=load(HEAD K2 SIG "none\n" ENTRY ")\n");
    get(m,"k");
    assert(!silex_gpu_module_unload(s,m));
    m=load(HEAD K2);
    silex_gpu_kernel_t missing={1,2};
    assert(silex_gpu_kernel_get(s,m,"k",1,&missing)==SILEX_GPU_ERR_KERNEL_NOT_FOUND);
    ZERO(missing);
    assert(!silex_gpu_module_unload(s,m));
    malformed(HEAD ENTRY ")\n");
    malformed(HEAD SIG "none\n" SIG "none\n" ENTRY ")\n");
    malformed(HEAD SIG "none\n" ENTRY ")\n" ENTRY ")\n");
    malformed(HEAD SIG "rw4\n" ENTRY ".param .u64 arg0)\n");
    malformed(HEAD SIG "rw4\n" ENTRY ".param .u32 arg0, .param .u64 arg1)\n");
    malformed(HEAD SIG "ro3\n" ENTRY TWO ")\n");
    malformed(HEAD SIG "ro0\n" ENTRY TWO ")\n");
    malformed(HEAD SIG "ro64\n" ENTRY TWO ")\n");
    malformed(HEAD "// silex.abi.v2 k block=0:0:0 none\n" ENTRY ")\n");
    malformed(HEAD SIG "none\n\n" ENTRY ")\n");
    malformed(HEAD SIG "none\n");
    malformed(HEAD SIG "rw4,\n" ENTRY TWO ")\n");
    malformed(HEAD " " SIG "none\n" ENTRY ")\n");
    malformed(HEAD "// silex.abi.v2 other block=0:64:0 none\n" ENTRY ")\n");
    malformed(HEAD "// silex.abi.v2 k block=0:9999999999999:0 none\n" ENTRY ")\n");
    {
        char mix65[4096]=HEAD SIG "u64";
        for(int i=1;i<63;i++) strcat(mix65,",u64");
        strcat(mix65,",ro4\n" ENTRY ".param .u64 arg0");
        for(int i=1;i<65;i++) sprintf(mix65+strlen(mix65),", .param .u64 arg%d",i);
        strcat(mix65,")\n");
        malformed(mix65);
    }
    char excess[4096]=HEAD SIG "u64";
    for(int i=1;i<65;i++) strcat(excess,",u64");
    strcat(excess,"\n" ENTRY ".param .u64 arg0");
    for(int i=1;i<65;i++) sprintf(excess+strlen(excess),", .param .u64 arg%d",i);
    strcat(excess,")\n");
    malformed(excess);
    m=load(HEAD SIG "none\n" ENTRY ")\n");
    silex_gpu_kernel_t k;
    struct { silex_gpu_kernel_t out; char name[2]; } bounds={{7,8},"x"};
    assert(silex_gpu_kernel_get(s,m,bounds.name,UINT64_MAX,&bounds.out)==INVALID);
    ZERO(bounds.out);
    const char *names[]={"","x","1bad","a-b","k\0x",NULL};
    uint64_t lengths[]={0,257,4,3,3,1};
    for(int i=0;i<6;i++){
        k=(silex_gpu_kernel_t){1,2};
        assert(silex_gpu_kernel_get(s,m,names[i],lengths[i],&k)==INVALID);
        ZERO(k);
    }
    assert(silex_gpu_kernel_get(s,m,"absent",6,&k)==SILEX_GPU_ERR_KERNEL_NOT_FOUND);
    ZERO(k);
    union {silex_gpu_module_t m; silex_gpu_kernel_t k; char text[64];} alias={.text=HEAD};
    assert(silex_gpu_module_load(s,1,(uint8_t*)alias.text,strlen(alias.text),&alias.m)==INVALID);
    assert(!strcmp(alias.text,HEAD));
    alias.text[0]='k';
    assert(silex_gpu_kernel_get(s,m,alias.text,1,&alias.k)==INVALID && alias.text[0]=='k');
    assert(!silex_gpu_module_unload(s,m));
}

static void attestation(void) {
    uint64_t storage[10]={9},n=99;
    uint8_t *nonce=(uint8_t*)storage,*report=nonce+32;
    assert(silex_gpu_attest(s,nonce,32,report,32,&n)==UNSUP && !n);
    assert(silex_gpu_attest(s,nonce,32,NULL,0,&n)==UNSUP && !n);
    assert(silex_gpu_attest(s,nonce,32,report,32,NULL)==INVALID);
    assert(silex_gpu_attest(s,nonce,32,NULL,1,&n)==INVALID && !n);
    assert(silex_gpu_attest(s,NULL,32,report,32,&n)==INVALID && !n);
    assert(silex_gpu_attest(s,nonce,31,report,32,&n)==INVALID && !n);
    n=99;
    assert(silex_gpu_attest(s,nonce,32,report-1,32,&n)==INVALID && !n);
    assert(silex_gpu_attest(s,nonce,32,report,32,storage)==INVALID && storage[0]==9);
    storage[4]=7;
    assert(silex_gpu_attest(s,nonce,32,report,32,storage+4)==INVALID && storage[4]==7);
}

#define RUN(k,a,n) silex_gpu_launch(s,t,k,&d,a,n)
#define CHANGE(field,value) do { \
    silex_gpu_arg_t saved=a[0]; a[0].field=(value); \
    assert(RUN(k,a,2)==REJECT); a[0]=saved; \
} while(0)
#define DIM(field,value) do { \
    silex_gpu_launch_desc_t saved=d; d.field=(value); \
    assert(RUN(k,a,2)==REJECT); d=saved; \
} while(0)

static void launches(void) {
    silex_gpu_module_t m=load(HEAD SIG "rw4,ro4\n" ENTRY TWO ", .param .u64 arg2, .param .u64 arg3)\n");
    silex_gpu_kernel_t k=get(m,"k"),other=get(m,"k");
    silex_gpu_arg_t a[2]={{.kind=2,.elem_count=2,.elem_bytes=4},{.kind=1,.elem_count=2,.elem_bytes=4}};
    silex_gpu_buffer_t b,c,secret;
    assert(!silex_gpu_buffer_alloc(s,8,0,&b));
    assert(!silex_gpu_buffer_alloc(s,8,0,&c));
    assert(!silex_gpu_buffer_alloc(s,8,1,&secret));
    a[0].buffer=b; a[1].buffer=c;
    uint64_t value=12345,n=0;
    assert(!silex_gpu_transfer(s,t,b,0,&value,8,8,1,0,&n) && n==8);
    assert(RUN(k,a,2)==UNSUP);
    value=0;
    assert(!silex_gpu_transfer(s,t,b,0,&value,8,8,2,0,&n) && value==12345);
    assert(!silex_gpu_buffer_wipe(s,t,b));
    assert(!silex_gpu_transfer(s,t,b,0,&value,8,8,2,0,&n) && !value);
    assert(silex_gpu_launch(s,t,k,NULL,a,2)==INVALID);
    assert(RUN(k,NULL,2)==INVALID);
    assert(RUN(k,a,1)==REJECT);
    silex_gpu_arg_t scalars[2]={{.kind=3,.scalar_u64=9},{.kind=3}};
    assert(RUN(k,scalars,2)==REJECT);
    CHANGE(kind,1);
    CHANGE(elem_bytes,1);
    CHANGE(elem_bytes,0);
    CHANGE(byte_offset,1);
    CHANGE(byte_offset,4);
    CHANGE(elem_count,UINT64_MAX);
    CHANGE(elem_count,3);
    CHANGE(buffer,c);
    CHANGE(_pad,1);
    CHANGE(scalar_u64,1);
    DIM(flags,1); DIM(shared_mem_bytes,1);
    DIM(grid_x,0); DIM(grid_x,524289); DIM(grid_y,2); DIM(grid_z,0);
    DIM(block_x,0); DIM(block_x,96); DIM(block_x,33); DIM(block_x,1025);
    DIM(block_y,2); DIM(block_z,0);
    a[0].protection=1;
    assert(RUN(k,a,2)==PROT);
    a[0].buffer=secret;
    assert(RUN(k,a,2)==PROT);
    assert(!silex_gpu_module_unload(s,m));
    assert(RUN(k,a,2)==STALE && RUN(other,a,2)==STALE);
    assert(silex_gpu_module_unload(s,m)==STALE);
    m=load(HEAD SIG "u64,u64\n" ENTRY TWO ")\n");
    k=get(m,"k");
    assert(RUN(k,scalars,2)==UNSUP);
    memcpy(a,scalars,sizeof a);
    CHANGE(protection,1); CHANGE(buffer.id,1); CHANGE(buffer.generation,1);
    CHANGE(byte_offset,1); CHANGE(elem_count,1); CHANGE(elem_bytes,1); CHANGE(_pad,1);
}

static void *exercise_streams(void *unused) {
    (void)unused;
    for(int i=0;i<256;i++){
        silex_gpu_stream_t local;
        assert(!silex_gpu_stream_create(s,&local));
        assert(!silex_gpu_stream_sync(s,local));
        assert(!silex_gpu_stream_destroy(s,local));
        assert(silex_gpu_stream_sync(s,local)==STALE);
    }
    return NULL;
}

int main(void) {
    assert(silex_gpu_rt_init(1)==SILEX_GPU_ERR_ABI_MISMATCH);
    assert(!silex_gpu_rt_init(2));
    s=(silex_gpu_session_t){7,8};
    assert(silex_gpu_session_open(1,0,1,&s)==INVALID);
    ZERO(s);
    assert(silex_gpu_session_open(0,0,0,&s)==UNSUP);
    ZERO(s);
    assert(!silex_gpu_session_open(1,1,0,&s));
    assert(!silex_gpu_stream_create(s,&t));
    assert(!silex_gpu_stream_sync(s,t));
    silex_gpu_buffer_t b={7,8};
    assert(silex_gpu_buffer_alloc(s,0,0,&b)==INVALID);
    ZERO(b);
    pthread_t threads[4];
    for(int i=0;i<4;i++) assert(!pthread_create(&threads[i],NULL,exercise_streams,NULL));
    for(int i=0;i<4;i++) assert(!pthread_join(threads[i],NULL));
    modules();
    attestation();
    launches();
    FILE *file=fopen("a.ptx","rb");
    assert(file);
    uint8_t bytes[65536];
    size_t len=fread(bytes,1,sizeof bytes,file);
    assert(feof(file) && !fclose(file));
    silex_gpu_module_t m;
    assert(!silex_gpu_module_load(s,1,bytes,len,&m));
    memset(bytes,0,len);
    silex_gpu_kernel_t k=get(m,"wide"),empty=get(m,"empty"),warp=get(m,"warp"),mixed=get(m,"mixed");
    assert(RUN(empty,NULL,0)==UNSUP && RUN(warp,NULL,0)==UNSUP);
    d.block_x=64;
    assert(RUN(warp,NULL,0)==REJECT && RUN(mixed,NULL,0)==UNSUP);
    d.block_x=65;
    assert(RUN(mixed,NULL,0)==REJECT);
    silex_gpu_arg_t args[14]={0};
    for(int i=0;i<12;i++){
        args[i].kind=1+i%2;
        args[i].elem_bytes=1u<<(i/2);
        args[i].elem_count=1;
        assert(!silex_gpu_buffer_alloc(s,32,0,&args[i].buffer));
    }
    args[12].kind=args[13].kind=3;
    assert(RUN(k,args,14)==UNSUP);
    assert(!silex_gpu_session_close(s));
    assert(!silex_gpu_session_open(1,0,0,&s));
    assert(silex_gpu_stream_sync(s,t)==STALE);
    assert(!silex_gpu_stream_create(s,&t));
    assert(RUN(k,args,14)==STALE);
    assert(silex_gpu_module_unload(s,m)==STALE);
    assert(silex_gpu_buffer_free(s,args[0].buffer)==STALE);
    assert(silex_gpu_buffer_alloc(s,32,1,&b)==PROT);
    ZERO(b);
    // Ordinary sessions cannot allocate confidential storage. An actual
    // confidential buffer from another session must also be rejected.
    silex_gpu_session_t owner;
    assert(!silex_gpu_session_open(1,1,0,&owner));
    assert(!silex_gpu_buffer_alloc(owner,32,1,&b));
    m=load(HEAD SIG "rw4\n" ENTRY TWO ")\n");
    k=get(m,"k");
    d.block_x=32;
    silex_gpu_stream_t owner_stream;
    assert(!silex_gpu_stream_create(owner,&owner_stream));
    silex_gpu_kernel_t foreign={1,2};
    assert(silex_gpu_kernel_get(owner,m,"k",1,&foreign)==SILEX_GPU_ERR_FOREIGN_HANDLE);
    ZERO(foreign);
    assert(silex_gpu_module_unload(owner,m)==SILEX_GPU_ERR_FOREIGN_HANDLE);
    assert(silex_gpu_buffer_wipe(s,t,b)==SILEX_GPU_ERR_FOREIGN_HANDLE);
    silex_gpu_arg_t secret={.kind=2,.protection=1,.buffer=b,.elem_bytes=4,.elem_count=1};
    assert(silex_gpu_launch(owner,owner_stream,k,&d,&secret,1)==SILEX_GPU_ERR_FOREIGN_HANDLE);
    assert(RUN(k,&secret,1)==SILEX_GPU_ERR_FOREIGN_HANDLE);
    assert(!silex_gpu_buffer_alloc(s,32,0,&secret.buffer));
    assert(RUN(k,&secret,1)==PROT);
    assert(!silex_gpu_session_close(owner));
    assert(!silex_gpu_session_close(s));
    silex_gpu_rt_shutdown();
}
"#;

// Include the implementation to exercise generation exhaustion and internal
// fault states that the public SIM API cannot create.
const SLOTS: &str = r#"
#include "sim.c"
#include <assert.h>
int main(void) {
    assert(!silex_gpu_rt_init(2));
    resources[1].generation=UINT32_MAX-1;
    silex_gpu_session_t s;
    assert(!silex_gpu_session_open(1,0,0,&s) && s.id==1);
    assert(!silex_gpu_session_close(s));
    assert(resources[1].generation==UINT32_MAX);
    assert(!silex_gpu_session_open(1,0,0,&s) && s.id!=1);
    silex_gpu_stream_t t;
    for(int i=0;i<ResourceLimit-2;i++) {
        assert(!silex_gpu_stream_create(s,&t) && t.id!=1);
    }
    assert(silex_gpu_stream_create(s,&t)==SILEX_GPU_ERR_CAPACITY && !t.id && !t.generation);
    assert(!silex_gpu_session_close(s));
    assert(!silex_gpu_session_open(1,0,0,&s) && s.id!=1);
    assert(!silex_gpu_stream_create(s,&t));
    // Inject a protection inconsistency that allocation normally prevents.
    const uint8_t src[]=".version 8.0\n.target sm_80\n// silex.abi.v2 k block=0:1024:0 rw4\n"
                        ".visible .entry k(.param .u64 arg0, .param .u64 arg1)\n";
    silex_gpu_module_t m;
    silex_gpu_kernel_t k;
    silex_gpu_arg_t a={.kind=2,.protection=1,.elem_bytes=4,.elem_count=1};
    silex_gpu_launch_desc_t d={1,1,1,1,1,1,0,0};
    assert(!silex_gpu_module_load(s,1,src,sizeof(src)-1,&m));
    assert(!silex_gpu_kernel_get(s,m,"k",1,&k));
    assert(!silex_gpu_buffer_alloc(s,4,0,&a.buffer));
    resources[a.buffer.id].protection=1;
    assert(silex_gpu_launch(s,t,k,&d,&a,1)==SILEX_GPU_ERR_PROTECTION_MISMATCH);
    resources[a.buffer.id].protection=0;
    a.protection=0;
    resources[s.id].poisoned=true;
#define POISON SILEX_GPU_ERR_SESSION_POISONED
    silex_gpu_stream_t stream=t;
    silex_gpu_buffer_t buffer=a.buffer;
    silex_gpu_module_t module=m;
    silex_gpu_kernel_t kernel=k;
    assert(silex_gpu_stream_create(s,&stream)==POISON && !stream.id && !stream.generation);
    assert(silex_gpu_stream_destroy(s,t)==POISON);
    assert(silex_gpu_buffer_alloc(s,4,0,&buffer)==POISON && !buffer.id && !buffer.generation);
    assert(silex_gpu_buffer_free(s,a.buffer)==POISON);
    uint32_t host=42;
    for(uint32_t direction=1;direction<=2;direction++){
        uint64_t done=99;
        assert(silex_gpu_transfer(s,t,a.buffer,0,&host,4,4,direction,0,&done)==POISON);
        assert(!done && host==42);
    }
    assert(silex_gpu_module_load(s,1,src,sizeof(src)-1,&module)==POISON);
    assert(!module.id && !module.generation);
    assert(silex_gpu_module_unload(s,m)==POISON);
    assert(silex_gpu_kernel_get(s,m,"k",1,&kernel)==POISON && !kernel.id && !kernel.generation);
    assert(silex_gpu_launch(s,t,k,&d,&a,1)==POISON);
    assert(silex_gpu_stream_sync(s,t)==POISON);
    assert(silex_gpu_buffer_wipe(s,t,a.buffer)==POISON);
    uint8_t nonce[32]={0},report[32];
    uint64_t len=99;
    assert(silex_gpu_attest(s,nonce,32,report,32,&len)==POISON && !len);
    assert(!silex_gpu_session_close(s));
    silex_gpu_rt_shutdown();
}
"#;
