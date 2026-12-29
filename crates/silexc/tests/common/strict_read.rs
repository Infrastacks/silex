fn dirty_slot() {
    use silex_diag::{DiagBag, FileId};
    use silex_ir::{IrInst, IrTerminator, verify_ir};
    use silex_typeck::intrinsics::FsOp;
    let mut diag = DiagBag::new();
    let source = r#"module m
fn load(inout h:FileHandle[ReadOnly,Root("/")]){
    var a:[u8;8]@enclave=[0u8;8];
    let _=fs_read_enclave_strict(inout h,inout a[..]);
}"#;
    let module = silex_parser::parse_module(FileId(0), source, &mut diag).unwrap();
    let policy = silex_typeck::BuildPolicy::parse(
        &format!("[policy]\ncapabilities=[{GRANT}]"),
        FileId(1),
        &mut diag,
    )
    .unwrap();
    let program = silex_typeck::check_package_for_target(
        &[("m.sx".into(), module)],
        policy,
        false,
        silex_ast::TargetLayout::default(),
        &mut diag,
    )
    .unwrap()
    .pop()
    .unwrap();
    let mut ir = silex_ir::lower_program(&program, &mut diag).unwrap();
    verify_ir(&ir).unwrap();
    let f = &mut ir.functions[0];
    let wipes: Vec<_> = f
        .locals
        .iter()
        .filter(|s| s.ptr.space == silex_ir::MemorySpace::Enclave)
        .map(|s| silex_ir::Instruction {
            span: f.span,
            outputs: vec![],
            kind: IrInst::VolatileZeroize {
                ptr: s.ptr,
                len: s.size,
            },
        })
        .collect();
    assert!(!wipes.is_empty());
    let index = f
        .blocks
        .iter()
        .position(|b| {
            b.insts
                .iter()
                .any(|i| matches!(i.kind, IrInst::Fs(FsOp::ReadEnclaveStrict, ..)))
        })
        .unwrap();
    let block = &mut f.blocks[index];
    let at = block
        .insts
        .iter()
        .position(|i| matches!(i.kind, IrInst::Fs(FsOp::ReadEnclaveStrict, ..)))
        .unwrap();
    // Omit result handling so no later store can make this test pass by accident.
    block.insts.truncate(at + 1);
    block.insts.splice(at..at, wipes.clone());
    block.term = Some(IrTerminator::Return(None));

    let errors = verify_ir(&ir).unwrap_err();
    assert!(
        errors.iter().any(|e| e.contains("unwiped enclave slot")),
        "{errors:?}"
    );
    let mut clean = ir.clone();
    let insts = &mut clean.functions[0].blocks[index].insts;
    // Keep SSA definitions for unreachable result blocks without touching memory,
    // using ONLY the original pre-call wipes so removing ReadEnclaveStrict alone clears the error.
    let mut result = insts.pop().unwrap();
    assert_eq!(result.outputs.len(), 1);
    result.kind = IrInst::Const(0);
    insts.push(result);
    verify_ir(&clean).unwrap();
    // Separate positive control: keeping ReadEnclaveStrict passes once post-read wipes are added.
    ir.functions[0].blocks[index].insts.extend(wipes);
    verify_ir(&ir).unwrap();
}

fn fault_source(runtime: &str) -> String {
    let (before, after) = runtime
        .split_once("int __silex_fs_read_enclave_strict(")
        .unwrap();
    [
        before,
        r#"
#include <assert.h>
enum fault {
    OK, LOW_FD, NULL_OUT, NULL_BUF, FLAGS_ERROR, RDWR, WRONLY, PRE_ERROR,
    WRONG_USER, ROOT_OWNER, SET_UID, SET_GID, STICKY, GROUP_READ, OTHER_READ, GROUP_WRITE, OTHER_WRITE, EXEC, GROUP_RW, WRITE_ONLY, NO_ACCESS, HARD_LINK, FIFO, DIRECTORY, EMPTY, NEG_SIZE,
    TOO_BIG, ZERO_LEN, ZERO_RDWR, ZERO_PRE, SHORT_ERROR, SHORT_EOF, INTERRUPT,
    POST_ERROR, DEVICE, INODE, OWNER, GROUP, MODE, LINKS, GROW, SHRINK, MTIME, CTIME, MTIME_SEC, CTIME_SEC
};
static enum fault fault;
static int stats, reads, flags;
static unsigned split=1, delta=1, fill=0xa5;
static unsigned char dst[8];
static int access_flags(int fd, int cmd) {
    assert(fd == 7 && cmd == F_GETFL && !flags++ && !stats && !reads);
    if (fault == FLAGS_ERROR) { errno = EBADF; return -1; }
    if (fault == RDWR || fault == ZERO_RDWR) return O_RDWR;
    if (fault == WRONLY) return O_WRONLY;
    return O_RDONLY;
}
static int observe(int fd, struct stat *st) {
    assert(fd == 7 && flags == 1 && stats < 2);
    *st = (struct stat){.st_uid=123, .st_mode=S_IFREG|0600, .st_nlink=1, .st_size=3};
    if (++stats == 1) {
        assert(!reads);
        switch (fault) {
        case PRE_ERROR: case ZERO_PRE: errno=EACCES; return -1;
        case WRONG_USER: st->st_uid=123+delta; break;
        case ROOT_OWNER: st->st_uid=0; break;
        case SET_UID: st->st_mode |= 04000; break;
        case SET_GID: st->st_mode |= 02000; break;
        case STICKY: st->st_mode |= 01000; break;
        case GROUP_READ: st->st_mode=S_IFREG|0640; break;
        case OTHER_READ: st->st_mode=S_IFREG|0604; break;
        case GROUP_WRITE: st->st_mode=S_IFREG|0620; break;
        case OTHER_WRITE: st->st_mode=S_IFREG|0602; break;
        case EXEC: st->st_mode=S_IFREG|0700; break;
        case GROUP_RW: st->st_mode=S_IFREG|0660; break;
        case WRITE_ONLY: st->st_mode=S_IFREG|0200; break;
        case NO_ACCESS: st->st_mode=S_IFREG; break;
        case HARD_LINK: st->st_nlink=2; break;
        case FIFO: st->st_mode=S_IFIFO|0600; break;
        case DIRECTORY: st->st_mode=S_IFDIR|0600; break;
        case EMPTY: st->st_size=0; break;
        case NEG_SIZE: st->st_size=-1; break;
        case TOO_BIG: st->st_size=9; break;
        default: break;
        }
    } else {
        assert(reads == (fault == INTERRUPT ? 3 : 2));
        switch (fault) {
        case POST_ERROR: errno=EIO; return -1;
        case DEVICE: st->st_dev+=delta; break;
        case INODE: st->st_ino+=delta; break;
        case OWNER: st->st_uid+=delta; break;
        case GROUP: st->st_gid+=delta; break;
        case MODE: st->st_mode=S_IFREG|0400; break;
        case LINKS: st->st_nlink+=delta; break;
        case GROW: st->st_size+=delta; break;
        case SHRINK: st->st_size--; break;
#ifdef __APPLE__
        case MTIME: st->st_mtimespec.tv_nsec+=delta; break;
        case CTIME: st->st_ctimespec.tv_nsec+=delta; break;
        case MTIME_SEC: st->st_mtimespec.tv_sec+=delta; break;
        case CTIME_SEC: st->st_ctimespec.tv_sec+=delta; break;
#else
        case MTIME: st->st_mtim.tv_nsec+=delta; break;
        case CTIME: st->st_ctim.tv_nsec+=delta; break;
        case MTIME_SEC: st->st_mtim.tv_sec+=delta; break;
        case CTIME_SEC: st->st_ctim.tv_sec+=delta; break;
#endif
        default: break;
        }
    }
    return 0;
}
static ssize_t read_bytes(int fd, void *buf, size_t len, off_t off) {
    assert(fd == 7 && stats == 1 && reads < 3);
    assert(off == (reads ? split : 0) && len == 3-off && buf == dst+off);
    if (++reads == 1) { memcpy(dst,"abc",split); return split; }
    if (fault == SHORT_ERROR) { errno=EACCES; return -1; }
    if (fault == SHORT_EOF) return 0;
    if (fault == INTERRUPT && reads == 2) { errno=EINTR; return -1; }
    memcpy(buf,&"abc"[off],len);
    return len;
}
#define geteuid() 123
#define fstat(fd,st) observe(fd,st)
#define pread(fd,b,n,o) read_bytes(fd,b,n,o)
#define fcntl(fd,cmd) access_flags(fd,cmd)
int __silex_fs_read_enclave_strict("#,
        after,
        r#"
static void check(enum fault test, int expected) {
    fault=test;
    flags=stats=reads=0;
    size_t out=99;
    memset(dst,fill,sizeof dst);
    size_t len=(test==ZERO_LEN || test==ZERO_RDWR || test==ZERO_PRE) ? 0 : sizeof dst;
    int rc=__silex_fs_read_enclave_strict(test==LOW_FD ? 2 : 7,
        test==NULL_BUF ? NULL : dst,len,test==NULL_OUT ? NULL : &out);
    assert(rc==expected);
    if (test!=NULL_OUT) assert(out==(expected ? 0 : 3));
    if (!expected) assert(stats==2 && !memcmp(dst,"abc",3));
    if (test!=NULL_BUF)
        for (size_t i=expected ? 0 : 3; i<len; ++i) assert(dst[i]==0);
}
static void matrix(void) {
    check(OK,0);
    check(INTERRUPT,0);
    check(LOW_FD,SX_EBADF);
    check(NULL_OUT,SX_EINVAL);
    check(NULL_BUF,SX_EINVAL);
    check(FLAGS_ERROR,SX_EBADF);
    check(RDWR,SX_EPERM);
    check(WRONLY,SX_EPERM);
    check(PRE_ERROR,SX_EACCES);
    for (int i=WRONG_USER; i<=HARD_LINK; ++i) check(i,SX_EPERM);
    check(FIFO,SX_EINVAL);
    check(DIRECTORY,SX_EINVAL);
    check(EMPTY,SX_EINVAL);
    check(NEG_SIZE,SX_EINVAL);
    check(TOO_BIG,SX_EFBIG);
    check(ZERO_LEN,SX_EFBIG);
    check(ZERO_RDWR,SX_EPERM);
    check(ZERO_PRE,SX_EACCES);
    check(SHORT_ERROR,SX_EACCES);
    check(SHORT_EOF,SX_EIO);
    for (int i=POST_ERROR; i<=CTIME_SEC; ++i) check(i,SX_EPERM);
}
#ifndef TRIAL_SEED
#define TRIAL_SEED 0
#endif
int main(void) {
    matrix();
    uint64_t x=TRIAL_SEED;
    for (int i=0;i<16;i++) {
        x=x*6364136223846793005ULL+1;
        split=1+((x>>32)&1);
        delta=1+((x>>16)&127);
        fill=1+(x%255);
        matrix();
    }
}
"#,
    ]
    .concat()
}
fn run_faults(src: &str) -> std::process::Output {
    let d = wasi::temp();
    fs::write(d.0.join("faults.c"), src).unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args(["-O3", "faults.c", "-o", "faults"])
            .status()
            .unwrap()
            .success()
    );
    Command::new("./faults").current_dir(&d.0).output().unwrap()
}
