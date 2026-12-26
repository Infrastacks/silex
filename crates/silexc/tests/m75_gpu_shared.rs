#![forbid(unsafe_code)]
use std::{fs, path::PathBuf, process::Command};
fn fixture(name: &str, src: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/m75-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[policy]\ncapabilities = [\"Gpu\",\"Net\"]\n",
    )
    .unwrap();
    fs::write(dir.join("a.sx"), format!("module a\n{src}")).unwrap();
    dir
}
fn run(dir: &std::path::Path, args: &[&str], code: &str) {
    let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(dir)
        .args(args)
        .arg("--diag=json")
        .output()
        .unwrap();
    assert!(
        o.status.success() == code.is_empty() && format!("{o:?}").contains(code),
        "{code} {o:?}"
    );
}
#[test]
fn shared() {
    let dir = fixture(
        "shared",
        "kernel fn k(){var t:[f32;32]@gpu_shared; gpu_barrier();}",
    );
    run(&dir, &["build", "a.sx", "--emit=ir,ptx,mlir,spv"], "");
}
#[test]
fn rejected() {
    for (body, code) in [
        ("var t:[u8;49153]@gpu_shared;", "E0238"),
        ("var t:[u8;4]@gpu_shared; t[0]=1u8;", "E0219"),
        (
            "var go=0usize;if gpu_thread_id_x()==0{go=1;}if go==1{gpu_barrier();}",
            "E0237",
        ),
        ("if gpu_thread_id_x()==0{gpu_barrier();}", "E0237"),
        ("var t:[u8;4]@gpu_shared=[0u8;4];", "E0401"),
    ] {
        let dir = fixture("reject", &format!("kernel fn k(){{{body}}}"));
        run(&dir, &["build", "a.sx", "--emit=ir"], code);
    }
}

const MM: &str = r"kernel fn tiled_matmul_f32(inout out:MutSlice[u8]@gpu){
 var tile:[f32;4]@gpu_shared;
 let tid=gpu_thread_id_x();
 let gid=gpu_block_id_x()*gpu_block_dim_x()+tid;
 let init=tile[tid];
 let n=if tid==0{1i32}else if tid==1{2i32}else if tid==2{3i32}else{4i32};
 tile[tid]=init+i32_to_f32(n);
 gpu_barrier();
 let r0=if tid<2{tile[0]}else{tile[2]};
 let r1=if tid<2{tile[1]}else{tile[3]};
 let c0=if tid==0 || tid==2{tile[0]}else{tile[1]};
 let c1=if tid==0 || tid==2{tile[2]}else{tile[3]};
 let dot=r0*c0+r1*c1;
 let expected=if tid==0{7i32}else if tid==1{10i32}else if tid==2{15i32}else{22i32};
 if gid<out.len(){out[gid]=if dot==i32_to_f32(expected){1u8}else{0u8};}
}
fn sim_test_mm(let g:cap Gpu,inout public_o:MutSlice[u8]@gpu,inout dst:MutSlice[u8]){
 gpu_launch(tiled_matmul_f32,2,4,g,inout public_o);
 copy_from_gpu(public_o,inout dst,g);
 var i=0usize;while i<8{if dst[i]!=1u8 {let x=dst[9];}i=i+1;}
}";

const ATTN: &str = r"kernel fn attention(inout out:MutSlice[u8]@gpu){
 var scores:[f32;4]@gpu_shared;
 let tid=gpu_thread_id_x();
 let gid=gpu_block_id_x()*gpu_block_dim_x()+tid;
 let q=i32_to_f32(2i32);
 let key=if tid<2{i32_to_f32(1i32)}else{q};
 scores[tid]=q*key;
 gpu_barrier();
 let max_score=scores[3];
 let a=f32_exp(scores[0]-max_score);
 let b=f32_exp(scores[1]-max_score);
 let c=f32_exp(scores[2]-max_score);
 let d=f32_exp(scores[3]-max_score);
 let weight=(c+d)/(a+b+c+d);
 if gid<out.len(){out[gid]=if weight*q>i32_to_f32(1i32) && weight<i32_to_f32(1i32){1u8}else{0u8};}
}
fn sim_test_softmax(let g:cap Gpu,inout public_o:MutSlice[u8]@gpu,inout dst:MutSlice[u8]){
 gpu_launch(attention,2,4,g,inout public_o);
 copy_from_gpu(public_o,inout dst,g);
 var i=0usize;while i<8{if dst[i]!=1u8 {let x=dst[9];}i=i+1;}
}";

const WARP: &str = r"kernel fn k(inout o:MutSlice[u8]@gpu){
 let tid=gpu_thread_id_x();
 let gid=gpu_block_id_x()*gpu_block_dim_x()+tid;
 let x=if tid==1 {i32_to_f32(42i32)}else{i32_to_f32(0i32)};
 let y=gpu_warp_shuffle_xor_f32(x,1u32);
 if gid<o.len(){if y==i32_to_f32(42i32){o[gid]=1u8;}}
}
fn sim_test_w(let g:cap Gpu,inout public_o:MutSlice[u8]@gpu,inout dst:MutSlice[u8]){
 gpu_launch(k,1,32,g,inout public_o);
 copy_from_gpu(public_o,inout dst,g);
 if dst[0]!=1u8 || dst[1]!=0u8 {let x=dst[9];}
}";

const MMA: &str = r"kernel fn k(inout x:MutSlice[f16]@gpu,inout o:MutSlice[u8]@gpu){
 if gpu_block_id_x()==0 && gpu_thread_id_x()==0 {
 x[0]=f16_from_bits(16384u16);
 x[7]=f16_from_bits(15360u16);
 let a=simd_load_f16x8(x,0);
 let y=gpu_mma_f16_f32(a,a,i32_to_f32(3i32));
 if y==i32_to_f32(8i32){o[0]=1u8;}
 }
}
fn sim_test_a(let g:cap Gpu,inout public_x:MutSlice[f16]@gpu,inout public_o:MutSlice[u8]@gpu,inout dst:MutSlice[u8]){
 gpu_launch(k,1,1,g,inout public_x,inout public_o);
 copy_from_gpu(public_o,inout dst,g);
 if dst[0]!=1u8{let x=dst[9];}
}";

const LOOP: &str =
    r"kernel fn k(){var t:[u8;4]@gpu_shared;var i=0usize;while i<3 {gpu_barrier();i=i+1;}}";

const A: &str = r"kernel fn tiled_matmul_f32(inout a:MutSlice[f32]@gpu,inout o:MutSlice[f32]@gpu){
 var t:[f32;4]@gpu_shared;
 let i=gpu_thread_id_x();
 let j=gpu_block_id_x()*gpu_block_dim_x()+i;
 if j<a.len(){t[i]=a[j];}
 gpu_barrier();
 let x=t[0]*t[1]+t[2]*t[3];
 if j<o.len(){o[j]=x;}
}
fn sim_test_mm(let g:cap Gpu, inout public_a:MutSlice[f32]@gpu,inout public_o:MutSlice[f32]@gpu,inout src:MutSlice[f32]){
 gpu_launch(tiled_matmul_f32,1,4,g,inout public_a,inout public_o);
}";
#[test]
fn kernels() {
    for (name, src, needle) in [
        ("matmul", MM, "mul.rn.f32"),
        ("attention", ATTN, "div.rn.f32"),
        ("shuffle", WARP, "shfl.sync.bfly.b32"),
        ("mma", MMA, "fma.rn.f32"),
    ] {
        let dir = fixture(name, src);
        run(&dir, &["test", "a.sx", "--gpu=sim"], "");
        run(&dir, &["build", "a.sx", "--emit=ptx,mlir"], "");
        let ptx = fs::read_to_string(dir.join("a.ptx")).unwrap();
        assert!(ptx.contains(needle), "{name}");
        let n = match name {
            "shuffle" => 32,
            "mma" => 1,
            _ => 4,
        };
        assert!(ptx.contains(&format!(".reqntid {n},1,1")));
        for dim in ["ntid.y", "ntid.z", "nctaid.y", "nctaid.z"] {
            assert!(ptx.contains(&format!(
                "mov.u32 %r, %{dim};\n setp.ne.u32 %p, %r, 1;\n @%p trap;"
            )));
        }
        let mlir = fs::read_to_string(dir.join("a.mlir")).unwrap();
        let guard = mlir.split_once("  ^launch:").unwrap().0;
        for dim in ["block_dim y", "block_dim z", "grid_dim y", "grid_dim z"] {
            assert!(guard.contains(&format!("gpu.{dim}")));
        }
        assert!(guard.contains(&format!("%blockLimit = arith.constant {n} : index")));
        assert!(guard.contains("arith.cmpi eq, %blockX, %blockLimit"));
        assert_eq!(guard.contains("%fullWarp"), name == "shuffle");
        assert!(!guard.contains("gpu.barrier"));
        if src.contains("@gpu_shared") {
            for op in [
                ".shared .align",
                "cvta.shared.u64",
                "st.volatile.u8",
                "bar.sync 0;\n @%failed trap;",
            ] {
                assert!(ptx.contains(op), "{op}");
            }
            assert!(ptx.matches("bar.sync 0").count() >= 4);
            for op in [
                "gpu.barrier",
                "llvm.store volatile",
                "workgroup(",
                "llvm.align = 4 : i64",
            ] {
                assert!(mlir.contains(op), "{op}");
            }
        }
    }
}
#[test]
fn device_storage() {
    for expr in ["t[0]*t[1]", "t[0]+t[1]"] {
        let dir = fixture("contraction", &A.replace("t[0]*t[1]+t[2]*t[3]", expr));
        run(&dir, &["build", "a.sx", "--emit=spv"], "E0604");
    }
    let dir = fixture("spirv", &A.replace("t[0]*t[1]+t[2]*t[3]", "t[0]"));
    run(&dir, &["build", "a.sx", "--emit=spv,ptx"], "");
    let text = fs::read_to_string(dir.join("a.spv.mlir")).unwrap();
    for op in [
        "spirv.ControlBarrier",
        "AcquireRelease|WorkgroupMemory",
        "Workgroup>",
        "Volatile",
        "%vNumWorkgroups[1 : i32]",
        "%vNumWorkgroups[2 : i32]",
        "spirv.BranchConditional %predBadGrid",
        "spirv.mlir.loop",
    ] {
        assert!(text.contains(op), "{op}");
    }
    for (name, src) in [
        (
            "mma_spv",
            r"kernel fn mma(let x:Slice[f16]@gpu, inout o:MutSlice[f32]@gpu) {
              let gid = gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();
              let a = simd_load_f16x8(x,0);
              o[gid] = gpu_mma_f16_f32(a,a,i32_to_f32(3i32));
          }",
        ),
        (
            "vectors",
            "kernel fn k(let x:Slice[v4f32]@gpu,inout o:MutSlice[v4f32]@gpu){let i=gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();o[i]=x[i];}",
        ),
    ] {
        let dir = fixture(name, src);
        run(&dir, &["build", "a.sx", "--emit=ptx,spv,mlir"], "");
        if name == "mma_spv" {
            let spv = fs::read_to_string(dir.join("a.spv.mlir")).unwrap();
            assert_eq!(spv.matches("spirv.GL.Fma").count(), 8);
            assert!(!spv.contains("i16 to i16"));
        }
    }
    let dir = fixture("uniform", LOOP);
    run(&dir, &["build", "a.sx", "--emit=ir,ptx,spv"], "");
    let dir = fixture("subgroup", WARP);
    run(&dir, &["build", "a.sx", "--emit=spv"], "E0604");
}
#[test]
fn race_pairs() {
    for src in [
        "kernel fn k(){var t:[u8;2]@gpu_shared;let i=gpu_thread_id_x();if i==0{t[0]=1u8;}if i==0{let x=t[0];}}",
        "kernel fn k(inout o:MutSlice[u8]@gpu){if gpu_block_id_x()==0 && gpu_thread_id_x()==0{o[0]=1u8;let x=o[0];}}",
        "kernel fn k(){var t:[u8;1024]@gpu_shared;let i=gpu_thread_id_x();var j=0usize;while j<2{t[i]=1u8;gpu_barrier();let x=t[0];gpu_barrier();j=j+1;}}",
    ] {
        let dir = fixture("disjoint", src);
        run(&dir, &["check", "a.sx"], "");
    }
    for src in [
        "kernel fn k(){var t:[u8;2]@gpu_shared;let i=gpu_thread_id_x();if i==0{t[0]=1u8;}if i==1{t[0]=2u8;}}",
        "kernel fn k(){var t:[u8;2]@gpu_shared;if gpu_thread_id_x()==0{t[0]=1u8;}let a=t[0];}",
        "kernel fn k(inout o:MutSlice[u8]@gpu){if gpu_block_id_x()==0 && gpu_thread_id_x()==0{o[0]=1u8;}gpu_barrier();let x=o[0];}",
        "kernel fn k(inout o:MutSlice[u8]@gpu){o[gpu_thread_id_x()]=1u8;}",
        "kernel fn k(let a:Slice[usize]@gpu,inout o:MutSlice[u8]@gpu){o[a[gpu_thread_id_x()]]=1u8;}",
        "kernel fn k(){var t:[u8;4]@gpu_shared;var i=0usize;while i<2{let x=t[0];if gpu_thread_id_x()==0{t[0]=x;}i=i+1;}}",
    ] {
        let dir = fixture("pairs", src);
        run(&dir, &["check", "a.sx"], "E0219");
    }
}
#[test]
fn divergence() {
    for src in [
        "kernel fn k(let a:Slice[usize]@gpu){let v=a[gpu_thread_id_x()];gpu_barrier();}"
            .to_string(),
        "kernel fn k(){var i=gpu_thread_id_x();while i>0{i=i-1;}gpu_barrier();}".to_string(),
        "kernel fn k(){var t:[u8;8]@gpu_shared;if gpu_thread_id_x()==1{return;}}".to_string(),
        WARP.replace("1u32", "32u32"),
        WARP.replace("x,1u32", "x,if tid==0{1u32}else{2u32}"),
        WARP.replace(",32,g", ",31,g"),
    ] {
        let dir = fixture("divergent", &src);
        run(&dir, &["check", "a.sx"], "E0237");
    }
}
#[test]
fn placement_and_budget() {
    for src in [
        "fn f(){var x:[u8;4]@gpu_shared;}",
        "kernel fn k(){if true{var x:[u8;4]@gpu_shared;}}",
        "struct S{x:[u8;4]@gpu_shared}",
        "fn f()->[u8;4]@gpu_shared{[0u8;4]}",
        "extern \"C\" {fn x(let a:Slice[u8]@gpu_shared);}",
        "kernel fn k(){var x:[u8;4]@gpu_shared;let a=x;}",
        "kernel fn k(){var x:[u8;4]@gpu_shared;let a=x[..];}",
        "kernel fn k(){var x:[u8;4]@gpu_shared;copy_to_gpu(x,inout x,x);}",
    ] {
        let dir = fixture("escape", src);
        run(&dir, &["check", "a.sx"], "E0401");
    }
    for (n, code) in [(65536, ""), (98305, "E0238"), (49152, "E0238")] {
        let dir = fixture("limit", "kernel fn k(){var t:[u8;65536]@gpu_shared;}");
        fs::write(
            dir.join("silex.toml"),
            format!("[gpu]\nmax_shared_bytes={n}\n"),
        )
        .unwrap();
        run(&dir, &["check", "a.sx"], code);
    }
    let dir = fixture(
        "padding",
        "kernel fn k(){var x:[u8;1]@gpu_shared;var y:[u64;1]@gpu_shared;}",
    );
    fs::write(dir.join("silex.toml"), "[gpu]\nmax_shared_bytes=9\n").unwrap();
    run(&dir, &["check", "a.sx"], "E0238");
}
fn c_test(name: &str, code: &str) -> PathBuf {
    let dir = fixture(name, "");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../include");
    fs::write(dir.join("test.c"), code).unwrap();
    let result = Command::new("cc")
        .current_dir(&dir)
        .args(["-O2", "-pthread", "-I"])
        .arg(root)
        .args(["test.c", "-o", "test"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    dir.join("test")
}
#[test]
fn dynamic_shadow() {
    // Exercise the same runtime callbacks below the static rejection gate.
    let exe = c_test(
        "shadow",
        &format!(
            "{}\n{}",
            include_str!("../src/sim.c"),
            r"
static int mode;
static unsigned char buffer[8];
static void kernel(size_t grid,size_t dim,size_t block,size_t tid){
 uintptr_t tile=silex_sim_shared(0);
 if (*(unsigned char*)(tile+tid)) _exit(91);
 if (mode==1) silex_sim_access((uintptr_t)buffer,tid,1,3);
 if (mode==2) silex_sim_access(tile,tid,2,tid==0);
 if (mode==3 && tid==0) silex_sim_barrier(17);
 if (mode==5) { *(unsigned char*)(tile+tid)=99; silex_sim_fail(); }
 if (mode==4) {
   silex_sim_access(tile,tid,1,1);
   *(unsigned char*)(tile+tid)=42;
   silex_sim_barrier(7);
   silex_sim_access(tile,1-tid,1,0);
   if (*(unsigned char*)(tile+1-tid)!=42) _exit(92);
 }
}
int main(int argc,char **argv){
 mode=atoi(argv[1]);
 silex_sim_run(kernel,2,2,8);
 return 0;
}
"
        ),
    );
    for (mode, expected) in [(1, 97), (2, 97), (3, 97), (4, 0), (5, 97)] {
        assert_eq!(
            Command::new(&exe)
                .arg(mode.to_string())
                .status()
                .unwrap()
                .code(),
            Some(expected)
        );
    }
}
#[test]
fn half_close() {
    let dir = fixture(
        "net",
        "fn f(inout s:TcpStream[Net])->Result[(),i32]{net_tcp_shutdown_write(inout s)}",
    );
    for mode in ["--dev", "--release"] {
        run(&dir, &["build", "a.sx", "--emit=obj", mode], "");
    }
    fs::write(dir.join("silex.toml"), "[policy]\ncapabilities=[]\n").unwrap();
    run(&dir, &["check", "a.sx"], "E0503");
    let exe = c_test(
        "shutdown",
        &format!(
            "{}\n{}",
            silex_codegen_mlir::NET_RUNTIME,
            r"
#include <assert.h>
int main(void){
 int p[2],h,next;
 assert(socketpair(AF_UNIX,SOCK_STREAM,0,p)==0);
 assert(register_stream(p[0],&h)==0);
 assert(__silex_net_tcp_shutdown_write(h)==0);
 assert(__silex_net_tcp_shutdown_write(h)==0);
 char v='A';size_t n;
 assert(read(p[1],&v,1)==0);
 assert(write(p[1],&v,1)==1);
 assert(__silex_net_tcp_read(h,&v,1,&n)==0 && n==1 && v=='A');
 assert(__silex_net_tcp_close(h)==0);
 close(p[1]);
 assert(socketpair(AF_UNIX,SOCK_STREAM,0,p)==0);
 assert(register_stream(p[0],&next)==0);
 assert(__silex_net_tcp_shutdown_write(h)!=0);
 assert(__silex_net_tcp_shutdown_write(-1)!=0);
 // Holding the peer slot must not block a write on this stream.
 int peer;
 assert(register_stream(p[1],&peer)==0);
 alarm(5);
 int held=__silex_net_stream_acquire(peer);
 assert(held==p[1]);
 assert(__silex_net_tcp_write(next,&v,1,&n)==0 && n==1);
 __silex_net_stream_release(held);
 alarm(0);
 assert(read(p[1],&v,1)==1);
 assert(__silex_net_tcp_close(next)==0);
 assert(__silex_net_tcp_close(peer)==0);
 assert(socketpair(AF_UNIX,SOCK_STREAM,0,p)==0);
 streams[p[0]].generation=32768;
 assert(register_stream(p[0],&next)==0);
 assert(__silex_net_tcp_shutdown_write(next)==0);
 assert(read(p[1],&v,1)==0);
 return 0;
}
"
        ),
    );
    assert!(Command::new(exe).status().unwrap().success());
}

#[test]
fn shared_length_keeps_bounds_checks() {
    for branch in ["if", "while"] {
        let dir = fixture(
            branch,
            &format!(
                "kernel fn k(){{var t:[u8;4]@gpu_shared;var i=0usize;{branch} i<t.len(){{let x=t[4];i=i+1;}}}}"
            ),
        );
        run(&dir, &["build", "a.sx", "--emit=ir"], "");
        let ir = fs::read_to_string(dir.join("a.sx.ir")).unwrap();
        assert!(
            ir.lines()
                .any(|l| l.contains("BoundsCheck") && l.contains("elidable: false")),
            "{branch}: {ir}"
        );
    }
}

#[test]
fn shared_length_varying_trap() {
    let dir = fixture(
        "varying",
        "kernel fn k(){var t:[u8;4]@gpu_shared;let i=gpu_thread_id_x();if i<t.len(){let x=t[4];}gpu_barrier();}",
    );
    run(&dir, &["check", "a.sx"], "E0237");
}

#[test]
fn one_thread_launch_still_checks_races() {
    let dir = fixture(
        "one",
        "kernel fn k(){var t:[u8;4]@gpu_shared;t[0]=1u8;} fn launch(let g:cap Gpu){gpu_launch(k,1,1,g);}",
    );
    run(&dir, &["check", "a.sx"], "E0219");
}

#[test]
fn mixed_and_dynamic_launch_limits() {
    let dir = fixture(
        "mixed",
        "kernel fn k(){var t:[u8;8]@gpu_shared;t[gpu_thread_id_x()]=1u8;} fn launch(let g:cap Gpu){gpu_launch(k,1,4,g);gpu_launch(k,1,8,g);}",
    );
    run(&dir, &["build", "a.sx", "--emit=ptx,mlir"], "");
    let mlir = fs::read_to_string(dir.join("a.mlir")).unwrap();
    assert!(mlir.contains("%blockLimit = arith.constant 8 : index"));
    assert!(mlir.contains("arith.cmpi ule, %blockX, %blockLimit"));
    let ptx = fs::read_to_string(dir.join("a.ptx")).unwrap();
    assert!(ptx.contains(".maxntid 1024,1,1"));
    assert!(ptx.contains("setp.gt.u32 %p, %r, 8;\n @%p trap;"));
    run(&dir, &["build", "a.sx", "--emit=spv"], "E0605");

    let dir = fixture(
        "dynamic",
        "kernel fn k(){} fn launch(let n:usize,let g:cap Gpu){gpu_launch(k,1,n,g);}",
    );
    run(&dir, &["build", "a.sx", "--emit=ptx,mlir"], "");
    let mlir = fs::read_to_string(dir.join("a.mlir")).unwrap();
    assert!(mlir.contains("%blockLimit = arith.constant 1024 : index"));
    assert!(mlir.contains("arith.cmpi ule, %blockX, %blockLimit"));
    assert!(
        fs::read_to_string(dir.join("a.ptx"))
            .unwrap()
            .contains(".maxntid 1024,1,1")
    );
}
