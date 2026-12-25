#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fmt::Write as _, process::Command, time::Instant};

fn run(src: &str, timed: bool) {
    let d = wasi::temp();
    d.source(src);
    for mode in ["--dev", "--release"] {
        let build = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args([
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--out",
                "out",
                "--no-cache",
            ])
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{mode} {}{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let start = Instant::now();
        let status = Command::new(d.0.join("out/m"))
            .env("SILEX_CACHE_DIR", "")
            .status()
            .unwrap();
        assert!(status.success(), "{mode} {status}");
        if timed {
            let elapsed = start.elapsed();
            eprintln!("{mode} nested validation {elapsed:?}");
            assert!(elapsed.as_secs_f64() < 1.0, "{mode} {elapsed:?}");
        }
    }
}

fn bytes(s: impl AsRef<[u8]>) -> String {
    format!(
        "[{}]",
        s.as_ref()
            .iter()
            .map(|x| format!("{x}u8"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

#[test]
fn heads() {
    let mut src = String::from(
        r#"
import std.http {HttpRequestMethod,HttpHeadResult,BodyFraming,HttpResult,http_parse_request_head,http_parse_response_head,http_head_find_header,http_parse_request,http_parse_response};
fn frame(let r:HttpHeadResult,let b:Slice[u8],copy request:bool)->usize {
    match r {
        HttpHeadResult::Invalid=>9usize,
        HttpHeadResult::Incomplete=>8usize,
        HttpHeadResult::Complete(h)=>{
            if h.header_end!=b.len {return 7usize;}
            if request {
                let name=b"HOST";
                match http_head_find_header(b,h,name[..]) {Option::Some(x)=>(),Option::None=>return 6usize};
            }
            match h.framing {
                BodyFraming::None=>0usize,BodyFraming::Chunked=>1usize,
                BodyFraming::CloseDelimited=>2usize,BodyFraming::ContentLength(n)=>10usize+n
            }
        }
    }
}
fn legacy_invalid(let r:HttpResult)->bool {
    match r {HttpResult::Invalid=>true,HttpResult::Incomplete=>false,HttpResult::Complete(x)=>false}
}
fn main(sink root:RootCap)->i32 {
"#,
    );
    let mut cases = vec![];
    for (method, field, want) in [
        ("GET", "", 0),
        ("POST", "Content-Length:0\r\n", 10),
        ("POST", "Content-Length: 5\r\n", 15),
        ("POST", "tRanSfer-Encoding:\t chunked \t\r\n", 1),
    ] {
        cases.push((
            format!("{method} / HTTP/1.1\r\nHost:x\r\n{field}\r\n"),
            "Request",
            want,
        ));
    }
    for h in [
        "Transfer-Encoding:chunked\r\nContent-Length:1",
        "Content-Length:1\r\nTransfer-Encoding:chunked",
        "Transfer-Encoding:chunked\r\nTransfer-Encoding:chunked",
        "Content-Length:1\r\nContent-Length:1",
        "Transfer-Encoding:gzip, chunked",
        "Transfer-Encoding:identity",
        "Transfer-Encoding: ",
        "Transfer-Encoding:Chunked",
        "X :a",
        " X:a",
        "\tX:a",
        "X:a\nb",
        "X:a\rb",
        "Content-Length:6",
        "Host:y",
        "X:\x01",
    ] {
        cases.push((
            format!("GET / HTTP/1.1\r\nHost:x\r\n{h}\r\n\r\n"),
            "Request",
            9,
        ));
    }
    cases.push((
        format!("GET / HTTP/1.1\r\nHost:x\r\n{}X", "X:a\r\n".repeat(31)),
        "Request",
        9,
    ));
    for host in [
        "",
        "a b",
        "a,b",
        "user@host",
        "host/path",
        "host:abc",
        "[::1",
        "[:::]",
        ":80",
        "x:",
        "x:65536",
        "[::1::2]",
        "[1:2:3:4:5:6:7:8:9]",
        "[::ffff:256.0.0.1]",
        "[v1.example]",
    ] {
        cases.push((
            format!("GET / HTTP/1.1\r\nHost:{host}\r\n\r\n"),
            "Request",
            9,
        ));
    }
    for host in [
        "[::]",
        "[1:2:3:4:5:6:7:8]:65535",
        "localhost:8080",
        "[::1]:443",
        "[::ffff:127.0.0.1]",
    ] {
        cases.push((
            format!("GET / HTTP/1.1\r\nHost:{host}\r\n\r\n"),
            "Request",
            0,
        ));
    }
    cases.push(("GET / HTTP/1.1\r\n\r\n".into(), "Request", 9));
    for status in [100, 204, 304, 200] {
        for (h, want) in [
            ("", 2),
            ("Content-Length:5\r\n", 15),
            ("Transfer-Encoding:chunked\r\n", 1),
        ] {
            let b = format!("HTTP/1.1 {status} OK\r\n{h}\r\n");
            cases.push((
                b.clone(),
                "Other",
                if status == 200 {
                    want
                } else if h.is_empty() {
                    0
                } else {
                    9
                },
            ));
            if status == 200 {
                cases.push((b.clone(), "Head", 0));
                cases.push((b, "Connect", 9));
            }
        }
    }
    for (i, (s, method, want)) in cases.iter().enumerate() {
        let req = *method == "Request";
        let call = if req {
            "http_parse_request_head(B,5usize)".into()
        } else {
            format!("http_parse_response_head(B,HttpRequestMethod::{method},5usize)")
        };
        writeln!(src, "let b{i}={};", bytes(s)).unwrap();
        if *want != 9 {
            writeln!(
                src,
                "for j in 0..b{i}.len {{if frame({},b{i}[0..j],{req})!=8 {{return 90i32;}}}}",
                call.replace('B', &format!("b{i}[0..j]"))
            )
            .unwrap();
        }
        writeln!(
            src,
            "if frame({},b{i}[..],{req})!={want} {{return {}i32;}}",
            call.replace('B', &format!("b{i}[..]")),
            i + 1
        )
        .unwrap();
        if req && *want == 1 || *method == "Other" && *want == 2 {
            let f = if req { "request" } else { "response" };
            writeln!(
                src,
                "if !legacy_invalid(http_parse_{f}(b{i}[..],5usize)){{return 91i32;}}"
            )
            .unwrap();
        }
    }
    src.push_str(r"
    var huge=[65u8;65536];
    let prefix=PREFIX;
    for j in 0..prefix.len {huge[j]=prefix[j];}
    for j in 0..16 {
        let pos=prefix.len+j*4096;
        huge[pos]=88u8;
        huge[pos+1]=58u8;
        if j<15 {huge[pos+4094]=13u8;huge[pos+4095]=10u8;}
    }
    if frame(http_parse_request_head(huge[..],5usize),huge[..],true)!=9 {return 93i32;}
    if frame(http_parse_response_head(huge[0..0],HttpRequestMethod::Connect,5usize),huge[0..0],false)!=9 {return 94i32;}
    ".replace("PREFIX",&bytes("GET / HTTP/1.1\r\nHost:x\r\n")).as_str());
    src.push_str("var long=[65u8;4097]; if frame(http_parse_request_head(long[..],5usize),long[..],true)!=9{return 92i32;} 0i32}");
    run(&src, false);
}

#[test]
fn chunks() {
    let mut src=String::from(r#"
import std.http {ChunkStatus,chunk_decoder_new,chunk_decoder_new_with_trailers,chunk_decode_step};
fn stream(let b:Slice[u8],copy stride:usize,let want:Slice[u8],copy trailers:bool)->bool {
    var d=chunk_decoder_new_with_trailers(want.len,trailers);
    var out=[0u8;64];
    var i=0usize;
    var n=0usize;
    while i<b.len {
        let stop=if stride>b.len-i {b.len} else {i+stride};
        let step=chunk_decode_step(inout d,b[i..stop],inout out[n..]);
        i=i+step.consumed;
        n=n+step.written;
        match step.status {
            ChunkStatus::NeedMore=>{if i!=stop {return false;}},
            ChunkStatus::OutputFull=>return false,
            ChunkStatus::Invalid=>return false,
            ChunkStatus::Done=>{
                if i+4!=b.len || n!=want.len {return false;}
                for j in 0..n {if out[j]!=want[j] {return false;}}
                let again=chunk_decode_step(inout d,b[i..],inout out[..]);
                match again.status {
                    ChunkStatus::Done=>return again.consumed==0 && again.written==0,
                    ChunkStatus::NeedMore=>return false,ChunkStatus::OutputFull=>return false,ChunkStatus::Invalid=>return false
                };
            }
        };
    }
    false
}
fn rejected(let b:Slice[u8],copy trailers:bool)->bool {
    var d=chunk_decoder_new_with_trailers(4usize,trailers);
    var out=[0u8;8];
    for j in 0..2 {
        let s=chunk_decode_step(inout d,b,inout out[..]);
        match s.status {
            ChunkStatus::Invalid=>{if j==1 && (s.consumed!=0 || s.written!=0) {return false;}},
            ChunkStatus::Done=>return false,ChunkStatus::NeedMore=>return false,ChunkStatus::OutputFull=>return false
        };
    }
    true
}
fn main(sink root:RootCap)->i32 {
    var long=[97u8;4100];
    long[0]=48u8;long[1]=13u8;long[2]=10u8;long[4]=58u8;
    if !rejected(long[..],true) {return 30i32;}
    let input=SINGLE;
    let multi=MULTI;
    let trail=TRAIL;
    let one=b"abcd";
    let all=b"abcdefghijklmn";
    for i in 1..9 {
        if !stream(input[..],i,one[..],false) || !stream(multi[..],i,all[..],false) || !stream(trail[..],i,one[..],true) {return 1i32;}
    }
    var d=chunk_decoder_new(4usize);
    var buf=[0u8;4];
    for j in 0..2 {
        let lo=j*3;
        let s=chunk_decode_step(inout d,input[lo..],inout buf[0..j*2]);
        match s.status {ChunkStatus::OutputFull=>(),ChunkStatus::Done=>return 2i32,ChunkStatus::Invalid=>return 3i32,ChunkStatus::NeedMore=>return 4i32};
        if s.written!=j*2 || s.consumed!=3-j {return 5i32;}
    }
    let final_step=chunk_decode_step(inout d,input[5..],inout buf[2..]);
    match final_step.status {ChunkStatus::Done=>(),ChunkStatus::Invalid=>return 6i32,ChunkStatus::OutputFull=>return 7i32,ChunkStatus::NeedMore=>return 8i32};
    if final_step.written!=2 || final_step.consumed!=input.len-9 || buf[0]!=97u8 || buf[3]!=100u8 {return 9i32;}
"#).replace("SINGLE",&bytes("4\r\nabcd\r\n0\r\n\r\nNEXT"))
.replace("MULTI",&bytes("0A\r\nabcdefghij\r\n4\r\nklmn\r\n0\r\n\r\nNEXT"))
.replace("TRAIL",&bytes("4\r\nabcd\r\n0\r\nX-Test: yes\r\n\r\nNEXT"));
    let many = format!("0\r\n{}\r\n", "X:y\r\n".repeat(33));
    for (i, b) in [
        "0\r\nX:y\r\n\r\n",
        "1;ext=1\r\n",
        "000000000\r\n",
        "g\r\n",
        "5\r\n",
        "3\r\nabc\r\n2\r\n",
        "\r\n",
        " 1\r\n",
        "1 \r\n",
        "1\r\nx!\n",
        "0\r\nContent-Length:0\r\n\r\n",
        "0\r\ntransfer-Encoding:chunked\r\n\r\n",
        "0\r\nHost:x\r\n\r\n",
        "0\r\nX :y\r\n\r\n",
        &many,
    ]
    .iter()
    .enumerate()
    {
        writeln!(
            src,
            "let bad{i}={};if !rejected(bad{i}[..],{}){{return {}i32;}}",
            bytes(b),
            i != 0,
            i + 10
        )
        .unwrap();
    }
    src.push_str("0i32}");
    run(&src, false);
}

#[test]
fn sse() {
    let mut src=String::from(r#"
import std.http {SseStatus,sse_parser_new,sse_parse_step};
fn events(let b:Slice[u8],let want:Slice[u8],copy stride:usize)->bool {
    var p=sse_parser_new(100usize);
    var out=[0u8;64];
    var n=0usize;
    var i=0usize;
    var count=0usize;
    let done=b"[DONE]";
    while i<b.len {
        let end=if stride>b.len-i {b.len} else {i+stride};
        let s=sse_parse_step(inout p,b[i..end],inout out[..],inout n);
        if s.consumed==0 || s.consumed>end-i {return false;}
        i=i+s.consumed;
        match s.status {
            SseStatus::Invalid=>return false,SseStatus::TooLong=>return false,
            SseStatus::NeedMore=>{if i!=end {return false;}},
            SseStatus::Event(k)=>{
                if n!=0 {return false;}
                if count==0 {
                    if k!=want.len {return false;}
                    for j in 0..k {if out[j]!=want[j] {return false;}}
                } else {
                    if k!=done.len {return false;}
                    for j in 0..k {if out[j]!=done[j] {return false;}}
                }
                count=count+1;
            }
        };
    }
    count==2
}
fn fail(let b:Slice[u8],copy long:bool)->bool {
    var p=sse_parser_new(9usize);
    var buf=[0u8;4];
    var n=0usize;
    for i in 0..2 {
        let s=sse_parse_step(inout p,b,inout buf[..],inout n);
        if i==1 && s.consumed!=0 {return false;}
        match s.status {
            SseStatus::Invalid=>{if long {return false;}},
            SseStatus::TooLong=>{if !long {return false;}},
            SseStatus::NeedMore=>return false,SseStatus::Event(k)=>return false
        };
    }
    true
}
fn main(sink root:RootCap)->i32 {
    let invalid=[226u8,130u8,32u8];
    var parser=sse_parser_new(16usize);
    var buf=[0u8;8];
    var len=0usize;
    for i in 0..3 {
        let part=sse_parse_step(inout parser,invalid[i..i+1],inout buf[..],inout len);
        match part.status {
            SseStatus::Invalid=>{if i!=2 {return 21i32;}},
            SseStatus::NeedMore=>{if i==2 {return 22i32;}},
            SseStatus::Event(k)=>return 23i32,SseStatus::TooLong=>return 24i32
        };
    }
    let stream=STREAM;
    let want=WANT;
    let chat=CHAT;
    let json=JSON;
    for i in 1..stream.len+1 {
        if !events(stream[..],want[..],i) || !events(chat[..],json[..],i) {return 1i32;}
    }
"#).replace("STREAM",&bytes("\u{feff}\r\n: keep-alive\r\nevent:test\rid:1\nretry:5\ndata:  😀\r\ndata\rdata:b\r\rdata: [DONE]\r\n\r\ndata:partial\n"))
.replace("WANT",&bytes(" 😀\n\nb")).replace("CHAT",&bytes("data: {\"choices\":[1]}\n\ndata: [DONE]\n\n")).replace("JSON",&bytes(r#"{"choices":[1]}"#));
    for (i, b) in [
        b":123456789".as_slice(),
        b"data:abc\ndata:x",
        b"data:\xff",
        b":\xed\xa0\x80",
        b"data:\xf0\x80\x80\x80",
        b":\xe2\n",
        b":\xf4\x90\x80\x80",
    ]
    .iter()
    .enumerate()
    {
        writeln!(
            src,
            "let bad{i}={};if !fail(bad{i}[..],{}){{return {}i32;}}",
            bytes(b),
            i < 2,
            i + 2
        )
        .unwrap();
    }
    src.push_str("0i32}");
    run(&src, false);
}

#[test]
fn bounded_validation() {
    // Put the large nested value first. A prefix scan would revisit it for
    // every subsequent member of both the inner and the outer object.
    let mut src = String::from(
        r"
import std.json {json_validate_with_limit,JsonError,json_cursor_new};
fn check(let b:Slice[u8],copy limit:usize,copy members:usize)->usize {
    match json_validate_with_limit(b,limit,members) {
        Result::Ok(x)=>0usize,
        Result::Err(e)=>match e {
            JsonError::Invalid=>1usize,JsonError::TooLong=>2usize,
            JsonError::TooDeep=>3usize,JsonError::DuplicateKey=>4usize
        }
    }
}
fn large(inout buf:MutSlice[u8])->bool {
    let start=PREFIX;
    let end=SUFFIX;
    for i in 0..start.len {buf[i]=start[i];}
    var p=buf.len-2-2*220*8-end.len;
    for i in 0..end.len {buf[p+i]=end[i];}
    p=p+end.len;
    for j in 0..2 {
        for i in 0..220 {
            buf[p]=44u8;
            buf[p+1]=34u8;
            buf[p+2]=48u8+((i/100) as u8);
            buf[p+3]=48u8+((i/10%10) as u8);
            buf[p+4]=48u8+((i%10) as u8);
            buf[p+5]=34u8;
            buf[p+6]=58u8;
            buf[p+7]=48u8;
            p=p+8;
        }
        buf[p]=125u8;
        p=p+1;
    }
    check(buf[..],buf.len,221usize)==0 && check(buf[..],buf.len-1,256usize)==2
}
fn main(sink root:RootCap)->i32 {
    var big=[97u8;1048576];
    if !large(inout big[..]) || !large(inout big[0..131072]) {return 1i32;}
",
    )
    .replace("PREFIX", &bytes("{\"outer\":{\"first\":[[\""))
    .replace("SUFFIX", &bytes("\"]]"));
    let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
    for (i, (b, m, want)) in [
        (b"{}".as_slice(), 257, 1),
        (br#"{"x":1,"y":2}"#, 1, 2),
        (br#"{"x":[{"a":1,"\u0061":0}]}"#, 256, 4),
        (deep.as_bytes(), 256, 3),
        (b"true 0", 256, 1),
        (br#""\ud800""#, 256, 1),
        (br#""\udc00""#, 256, 1),
        (b"\"\xc0\x80\"", 256, 1),
    ]
    .iter()
    .enumerate()
    {
        writeln!(src,"let bad{i}={};if check(bad{i}[..],100usize,{m}usize)!={want} {{return {}i32;}}match json_cursor_new(bad{i}[..],100usize,{m}usize){{Result::Ok(c)=>return 20i32,Result::Err(e)=>()}};",bytes(b),i+2).unwrap();
    }
    src.push_str("0i32}");
    run(&src, true);
}

#[test]
fn writer() {
    run(r#"
import std.json {JsonWriter};
fn test(inout buf:MutSlice[u8],copy mode:usize)->bool {
    var w=JsonWriter{buf:buf[..],off:0usize};
    let text=b"long";
    let invalid=[192u8,128u8];
    if mode==0 && (inout w).string(text[..]) {return false;}
    if mode==1 && (inout w).string(invalid[..]) {return false;}
    if mode==2 && (inout w).null() {return false;}
    w.off>w.buf.len && !(inout w).punctuation(91u8) && !(inout w).string(text[..]) && !(inout w).boolean(true) && !(inout w).uint(0u64)
}
fn main(sink root:RootCap)->i32 {
    var buf=[0u8;64];
    if !test(inout buf[0..3],0usize) || !test(inout buf[..],1usize) || !test(inout buf[0..3],2usize) {return 1i32;}
    var w=JsonWriter{buf:buf[..],off:0usize};
    let data=[31u8,34u8,92u8,8u8,12u8,10u8,13u8,9u8,195u8,169u8];
    let expected=EXPECTED;
    if !(inout w).string(data[..]) || w.off!=expected.len {return 2i32;}
    for i in 0..expected.len {if w.buf[i]!=expected[i] {return 3i32;}}
    0i32
}"#.replace("EXPECTED",&bytes(r#""\u001f\"\\\b\f\n\r\té""#)).as_str(),false);
}

#[test]
fn cursor() {
    let mut src=String::from(r#"
import std.json {
    JsonKind,JsonError,json_cursor_new,json_peek_kind,json_enter_object,json_next_field,json_key_eq,json_exit_object,
    json_enter_array,json_next_elem,json_exit_array,json_skip_value,json_decode_string,json_read_u64,json_read_i64,json_read_bool,json_read_null
};
fn walk(let b:Slice[u8])->Result[bool,JsonError] {
    var c=json_cursor_new(b,b.len,256usize)?;
    match json_peek_kind(b[1..],c) {Result::Ok(k)=>return Result::Ok(false),Result::Err(e)=>()};
    match json_peek_kind(b,c)? {
        JsonKind::Object=>(),JsonKind::Array=>return Result::Ok(false),JsonKind::Number=>return Result::Ok(false),
        JsonKind::Bool=>return Result::Ok(false),JsonKind::Null=>return Result::Ok(false),JsonKind::String=>return Result::Ok(false)
    };
    json_enter_object(b,inout c)?;
    match json_exit_object(b,inout c) {Result::Ok(x)=>return Result::Ok(false),Result::Err(e)=>()};
    match json_next_field(b,inout c)? {Option::None=>return Result::Ok(false),Option::Some(k)=>()};
    match json_next_field(b,inout c) {Result::Ok(x)=>return Result::Ok(false),Result::Err(e)=>()};
    match json_skip_value(b[1..],inout c) {Result::Ok(x)=>return Result::Ok(false),Result::Err(e)=>()};
    json_skip_value(b,inout c)?;
    let key=match json_next_field(b,inout c)? {Option::None=>return Result::Ok(false),Option::Some(k)=>k};
    let expected=b"a";
    if key.len!=8 || !json_key_eq(b,key,expected[..])? {return Result::Ok(false);}
    json_enter_array(b,inout c)?;
    if !json_next_elem(b,inout c)? {return Result::Ok(false);}
    match json_next_elem(b,inout c) {Result::Ok(x)=>return Result::Ok(false),Result::Err(e)=>()};
    match json_read_u64(b,inout c) {Result::Ok(x)=>return Result::Ok(false),Result::Err(e)=>()};
    var out=[0u8;8];
    match json_decode_string(b,inout c,inout out[0..2]) {
        Result::Ok(x)=>return Result::Ok(false),
        Result::Err(e)=>match e {
            JsonError::TooLong=>(),JsonError::Invalid=>return Result::Ok(false),
            JsonError::DuplicateKey=>return Result::Ok(false),JsonError::TooDeep=>return Result::Ok(false)
        }
    };
    let n=json_decode_string(b,inout c,inout out[..])?;
    if n!=5 || out[0]!=10u8 || out[1]!=240u8 || out[2]!=159u8 || out[3]!=152u8 || out[4]!=128u8 {return Result::Ok(false);}
    if !json_next_elem(b,inout c)? || json_read_u64(b,inout c)?!=18446744073709551615u64 {return Result::Ok(false);}
    if !json_next_elem(b,inout c)? || json_read_i64(b,inout c)?!=0i64-9223372036854775807i64-1i64 {return Result::Ok(false);}
    if !json_next_elem(b,inout c)? || json_read_i64(b,inout c)?!=9223372036854775807i64 {return Result::Ok(false);}
    if !json_next_elem(b,inout c)? || !json_read_bool(b,inout c)? {return Result::Ok(false);}
    if !json_next_elem(b,inout c)? || json_read_bool(b,inout c)? {return Result::Ok(false);}
    if !json_next_elem(b,inout c)? {return Result::Ok(false);}
    json_read_null(b,inout c)?;
    if !json_next_elem(b,inout c)? {return Result::Ok(false);}
    json_enter_object(b,inout c)?;
    match json_next_field(b,inout c)? {Option::None=>(),Option::Some(k)=>return Result::Ok(false)};
    match json_exit_array(b,inout c) {Result::Ok(x)=>return Result::Ok(false),Result::Err(e)=>()};
    json_exit_object(b,inout c)?;
    if !json_next_elem(b,inout c)? {return Result::Ok(false);}
    json_enter_array(b,inout c)?;
    if json_next_elem(b,inout c)? {return Result::Ok(false);}
    json_exit_array(b,inout c)?;
    if json_next_elem(b,inout c)? {return Result::Ok(false);}
    json_exit_array(b,inout c)?;
    match json_next_field(b,inout c)? {Option::None=>(),Option::Some(k)=>return Result::Ok(false)};
    json_exit_object(b,inout c)?;
    match json_peek_kind(b,c) {Result::Ok(k)=>Result::Ok(false),Result::Err(e)=>Result::Ok(true)}
}
fn rejects(let b:Slice[u8],copy signed:bool)->bool {
    var c=match json_cursor_new(b,b.len,256usize) {Result::Ok(x)=>x,Result::Err(e)=>return false};
    if signed {
        match json_read_i64(b,inout c) {Result::Ok(v)=>return false,Result::Err(e)=>()};
    } else {
        match json_read_u64(b,inout c) {Result::Ok(v)=>return false,Result::Err(e)=>()};
    }
    match json_skip_value(b,inout c) {Result::Ok(x)=>true,Result::Err(e)=>false}
}
fn main(sink root:RootCap)->i32 {
    let doc=DOC;
    match walk(doc[..]) {Result::Ok(x)=>{if !x {return 1i32;}},Result::Err(e)=>return 2i32};
"#).replace("DOC",&bytes(r#"  {"skip":{"nested":[{"x":"}]\""},2]}, "\u0061" : ["\n\uD83D\uDE00",18446744073709551615,-9223372036854775808,9223372036854775807,true,false,null,{},[]] } "#));
    for (i, (b, signed)) in [
        ("18446744073709551616", false),
        ("-1", false),
        ("9223372036854775808", true),
        ("-9223372036854775809", true),
        ("0.5", true),
        ("1e3", true),
        ("1.0", false),
        ("1E-2", false),
    ]
    .iter()
    .enumerate()
    {
        writeln!(
            src,
            "let num{i}={};if !rejects(num{i}[..],{signed}) {{return {}i32;}}",
            bytes(b),
            i + 3
        )
        .unwrap();
    }
    src.push_str("0i32}");
    run(&src, false);
}
