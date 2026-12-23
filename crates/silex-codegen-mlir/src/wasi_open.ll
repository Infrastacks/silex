
declare i32 @__silex_path_open(i32, i32, i32, i32, i32, i64, i64, i32, i32) "wasm-import-module"="wasi_snapshot_preview1" "wasm-import-name"="path_open"
declare i32 @llvm.wasm.memory.size.i32(i32)
define internal i32 @__silex_open(i32 %dir, i32 %buf, i32 %len, i32 %payload, i1 %create) noinline nounwind "target-cpu"="mvp" "target-features"="+bulk-memory" {
entry:
  %slot = alloca i32, align 4
  %last = sub i32 %len, 1
  %short = icmp ult i32 %last, 4096
  %pages = call i32 @llvm.wasm.memory.size.i32(i32 0)
  %wide = zext i32 %pages to i64
  %limit = shl i64 %wide, 16
  %base = zext i32 %buf to i64
  %size = zext i32 %len to i64
  %end = add i64 %base, %size
  %fits = icmp ule i64 %end, %limit
  %valid = and i1 %short, %fits
  br i1 %valid, label %scan, label %invalid
; State 0 = empty, 1 = ".", 2 = "..", 3 = ordinary segment.
scan:
  %i = phi i32 [0, %entry], [%next, %advance]
  %state = phi i32 [0, %entry], [%updated, %advance]
  %address = add i32 %buf, %i
  %ptr = inttoptr i32 %address to ptr
  %byte = load i8, ptr %ptr, align 1
  %nul = icmp eq i8 %byte, 0
  %back = icmp eq i8 %byte, 92
  %colon = icmp eq i8 %byte, 58
  %special = or i1 %back, %colon
  %bad = or i1 %nul, %special
  %slash = icmp eq i8 %byte, 47
  %partial = icmp ult i32 %state, 3
  %badseg = and i1 %slash, %partial
  %reject = or i1 %bad, %badseg
  br i1 %reject, label %invalid, label %advance
advance:
  %dot = icmp eq i8 %byte, 46
  %prefix = and i1 %partial, %dot
  %inc = add i32 %state, 1
  %segment = select i1 %prefix, i32 %inc, i32 3
  %updated = select i1 %slash, i32 0, i32 %segment
  %next = add i32 %i, 1
  %done = icmp eq i32 %next, %len
  br i1 %done, label %finish, label %scan
finish:
  %normal = icmp eq i32 %updated, 3
  br i1 %normal, label %open, label %invalid
invalid:
  ret i32 28
open:
  %flags = select i1 %create, i32 9, i32 0
  %rights = select i1 %create, i64 64, i64 2
  store volatile i32 -1, ptr %slot, align 4
  %addr = ptrtoint ptr %slot to i32
  %errno = call i32 @__silex_path_open(i32 %dir, i32 0, i32 %buf, i32 %len, i32 %flags, i64 %rights, i64 0, i32 0, i32 %addr)
  %ok = icmp eq i32 %errno, 0
  br i1 %ok, label %check, label %error
error:
  ret i32 %errno
check:
  %fd = load volatile i32, ptr %slot, align 4
  %missing = icmp eq i32 %fd, -1
  br i1 %missing, label %untouched, label %reserve
untouched:
  ret i32 61
reserve:
  %stdio = icmp ult i32 %fd, 3
  br i1 %stdio, label %close, label %success
close:
  call i32 @__silex_fd_close(i32 %fd)
  ret i32 8
success:
  %dst = inttoptr i32 %payload to ptr
  store i32 %fd, ptr %dst, align 1
  ret i32 0
}
