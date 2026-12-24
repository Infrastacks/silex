//! Strict UTF-8 lexer for Silex v0.1.

use silex_ast::IntPrim;
use silex_diag::{DiagBag, Diagnostic, ErrorCode, FileId, Span};

/// A single lexed token with its source byte span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// All token kinds produced by the Silex v0.1 lexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Identifiers & special underscore wildcard
    Ident(String),
    Underscore,

    // Literals
    IntLit {
        value: u128,
        suffix: Option<IntPrim>,
    },
    ByteLit(u8),
    ByteStrLit(Vec<u8>),
    /// Regular string literal (used only for ABI marker `"C"` in v0.1).
    StrLit(String),

    // Keywords
    KwModule,
    KwImport,
    KwPub,
    KwRepr,
    KwLinear,
    KwDyn,
    KwTrait,
    KwImpl,
    KwStruct,
    KwEnum,
    KwType,
    Where,
    KwConst,
    KwExtern,
    KwExport,
    Comptime,
    Kernel,
    KwFn,
    KwCap,
    KwLet,
    KwVar,
    KwInout,
    KwSink,
    KwCopy,
    KwIf,
    KwElse,
    KwMatch,
    KwWhile,
    KwLoop,
    KwFor,
    KwIn,
    KwReturn,
    KwBreak,
    KwContinue,
    KwAs,
    KwTrue,
    KwFalse,
    KwSlice,
    KwMutSlice,
    KwRootCap,

    // Delimiters & punctuation
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Colon,
    ColonColon,
    Dot,
    DotDot,
    Arrow,
    FatArrow,
    At,
    Question,

    // Operators
    Eq,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Shl,
    Shr,
    Amp,
    Caret,
    Pipe,
    AmpAmp,
    PipePipe,
    Bang,
    Tilde,

    Eof,
}

impl TokenKind {
    /// Human-readable description for diagnostics.
    pub fn describe(&self) -> &'static str {
        match self {
            Self::Ident(_) => "identifier",
            Self::Underscore => "`_`",
            Self::IntLit { .. } => "integer literal",
            Self::ByteLit(_) => "byte literal",
            Self::ByteStrLit(_) => "byte string literal",
            Self::StrLit(_) => "string literal",
            Self::KwModule => "`module`",
            Self::KwImport => "`import`",
            Self::KwPub => "`pub`",
            Self::KwRepr => "`repr`",
            Self::KwLinear => "`linear`",
            Self::KwDyn => "`dyn`",
            Self::KwTrait => "`trait`",
            Self::KwImpl => "`impl`",
            Self::KwStruct => "`struct`",
            Self::KwEnum => "`enum`",
            Self::Where => "`where`",
            Self::KwType => "`type`",
            Self::KwConst => "`const`",
            Self::KwExtern => "`extern`",
            Self::KwExport => "`export`",
            Self::Comptime => "`comptime`",
            Self::Kernel => "`kernel`",
            Self::KwFn => "`fn`",
            Self::KwCap => "`cap`",
            Self::KwLet => "`let`",
            Self::KwVar => "`var`",
            Self::KwInout => "`inout`",
            Self::KwSink => "`sink`",
            Self::KwCopy => "`copy`",
            Self::KwIf => "`if`",
            Self::KwElse => "`else`",
            Self::KwMatch => "`match`",
            Self::KwWhile => "`while`",
            Self::KwLoop => "`loop`",
            Self::KwFor => "`for`",
            Self::KwIn => "`in`",
            Self::KwReturn => "`return`",
            Self::KwBreak => "`break`",
            Self::KwContinue => "`continue`",
            Self::KwAs => "`as`",
            Self::KwTrue => "`true`",
            Self::KwFalse => "`false`",
            Self::KwSlice => "`Slice`",
            Self::KwMutSlice => "`MutSlice`",
            Self::KwRootCap => "`RootCap`",
            Self::LParen => "`(`",
            Self::RParen => "`)`",
            Self::LBrace => "`{`",
            Self::RBrace => "`}`",
            Self::LBracket => "`[`",
            Self::RBracket => "`]`",
            Self::Comma => "`,`",
            Self::Semi => "`;`",
            Self::Colon => "`:`",
            Self::ColonColon => "`::`",
            Self::Dot => "`.`",
            Self::DotDot => "`..`",
            Self::Arrow => "`->`",
            Self::FatArrow => "`=>`",
            Self::At => "`@`",
            Self::Question => "`?`",
            Self::Eq => "`=`",
            Self::EqEq => "`==`",
            Self::BangEq => "`!=`",
            Self::Lt => "`<`",
            Self::LtEq => "`<=`",
            Self::Gt => "`>`",
            Self::GtEq => "`>=`",
            Self::Plus => "`+`",
            Self::Minus => "`-`",
            Self::Star => "`*`",
            Self::Slash => "`/`",
            Self::Percent => "`%`",
            Self::Shl => "`<<`",
            Self::Shr => "`>>`",
            Self::Amp => "`&`",
            Self::Caret => "`^`",
            Self::Pipe => "`|`",
            Self::AmpAmp => "`&&`",
            Self::PipePipe => "`||`",
            Self::Tilde => "`~`",
            Self::Bang => "`!`",
            Self::Eof => "end of file",
        }
    }
}

/// Lex a UTF-8 Silex source string into a token stream terminated by [`TokenKind::Eof`].
pub fn lex(file: FileId, source: &str, diags: &mut DiagBag) -> Vec<Token> {
    let mut lexer = Lexer {
        file,
        src: source,
        pos: 0,
        comments: None,
        diags,
    };
    lexer.lex_all()
}

/// Source-ordered token and comment spans. Literal contents are opaque.
pub fn lex_with_comments(file: FileId, source: &str, diags: &mut DiagBag) -> Vec<Span> {
    let mut spans = Vec::new();
    let tokens = Lexer {
        file,
        src: source,
        pos: 0,
        diags,
        comments: Some(&mut spans),
    }
    .lex_all();
    spans.extend(
        tokens
            .into_iter()
            .filter(|t| t.kind != TokenKind::Eof)
            .map(|t| t.span),
    );
    spans.sort_unstable_by_key(|s| s.start);
    spans
}

struct Lexer<'a> {
    file: FileId,
    src: &'a str,
    pos: usize,
    comments: Option<&'a mut Vec<Span>>,
    diags: &'a mut DiagBag,
}

impl Lexer<'_> {
    fn span(&self, start: usize, end: usize) -> Span {
        let s = u32::try_from(start).unwrap_or(u32::MAX);
        let e = u32::try_from(end).unwrap_or(u32::MAX);
        Span::new(self.file, s, e)
    }

    fn rest(&self) -> &str {
        &self.src[self.pos..]
    }

    fn peek_byte(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn peek_byte_at(&self, offset: usize) -> Option<u8> {
        self.src.as_bytes().get(self.pos + offset).copied()
    }

    fn lex_all(&mut self) -> Vec<Token> {
        let mut tokens = Vec::new();

        // Reject leading UTF-8 BOM and continue lexing.
        if self.src.starts_with('\u{FEFF}') {
            let bom_len = '\u{FEFF}'.len_utf8();
            self.diags.push(Diagnostic::error(
                ErrorCode::E0101_INVALID_UTF8_BOM,
                self.span(0, bom_len),
                "UTF-8 byte order mark (BOM) is forbidden in Silex source files",
            ));
            self.pos = bom_len;
        }

        loop {
            self.skip_ws_and_comments();
            if self.pos >= self.src.len() {
                break;
            }

            let start = self.pos;
            let Some(b) = self.peek_byte() else {
                break;
            };

            // Byte literal b'...' and byte string literal b"..."
            if b == b'b' {
                match self.peek_byte_at(1) {
                    Some(b'\'') => {
                        if let Some(tok) = self.lex_byte_lit() {
                            tokens.push(tok);
                        }
                        continue;
                    }
                    Some(b'"') => {
                        if let Some(tok) = self.lex_byte_str_lit() {
                            tokens.push(tok);
                        }
                        continue;
                    }
                    _ => {}
                }
            }

            // String literal "..." (only `"C"` is valid in grammar)
            if b == b'"' {
                if let Some(tok) = self.lex_str_lit() {
                    tokens.push(tok);
                }
                continue;
            }

            // Integer literal
            if b.is_ascii_digit() {
                if let Some(tok) = self.lex_int_lit() {
                    tokens.push(tok);
                }
                continue;
            }

            // Identifier or keyword
            if b.is_ascii_alphabetic() || b == b'_' {
                tokens.push(self.lex_ident_or_keyword());
                continue;
            }

            // Punctuation and operators
            if let Some(tok) = self.lex_punct() {
                tokens.push(tok);
                continue;
            }

            // Unexpected character: consume full UTF-8 scalar and continue lexing.
            let Some(ch) = self.rest().chars().next() else {
                break;
            };
            self.pos += ch.len_utf8();
            self.diags.push(Diagnostic::error(
                ErrorCode::E0102_UNEXPECTED_TOKEN,
                self.span(start, self.pos),
                format!("unexpected character `{}`", ch.escape_default()),
            ));
        }

        tokens.push(Token {
            kind: TokenKind::Eof,
            span: self.span(self.src.len(), self.src.len()),
        });
        tokens
    }

    fn record_comment(&mut self, start: usize) {
        let span = self.span(start, self.pos);
        if let Some(spans) = &mut self.comments {
            spans.push(span);
        }
    }
    fn skip_ws_and_comments(&mut self) {
        while self.pos < self.src.len() {
            match self.peek_byte() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => {
                    self.pos += 1;
                }
                Some(b'/') if self.peek_byte_at(1) == Some(b'/') => {
                    let start = self.pos;
                    self.pos += 2;
                    while let Some(b) = self.peek_byte() {
                        if b == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                    self.record_comment(start);
                }
                Some(b'/') if self.peek_byte_at(1) == Some(b'*') => {
                    let start = self.pos;
                    self.pos += 2;
                    let mut depth: usize = 1;
                    while self.pos < self.src.len() && depth > 0 {
                        if self.peek_byte() == Some(b'/') && self.peek_byte_at(1) == Some(b'*') {
                            depth += 1;
                            self.pos += 2;
                        } else if self.peek_byte() == Some(b'*')
                            && self.peek_byte_at(1) == Some(b'/')
                        {
                            depth -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    self.record_comment(start);
                    if depth > 0 {
                        self.diags.push(Diagnostic::error(
                            ErrorCode::E0103_UNTERMINATED_LITERAL,
                            self.span(start, self.pos),
                            "unterminated block comment",
                        ));
                    }
                }
                _ => break,
            }
        }
    }

    fn lex_ident_or_keyword(&mut self) -> Token {
        let start = self.pos;
        while let Some(b) = self.peek_byte() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = &self.src[start..self.pos];
        if text.starts_with("silex_const_") {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0102_UNEXPECTED_TOKEN,
                self.span(start, self.pos),
                "silex_const_ is reserved for compiler instances",
            ));
        }
        let kind = match text {
            "_" => TokenKind::Underscore,
            "module" => TokenKind::KwModule,
            "import" => TokenKind::KwImport,
            "pub" => TokenKind::KwPub,
            "repr" => TokenKind::KwRepr,
            "linear" => TokenKind::KwLinear,
            "dyn" => TokenKind::KwDyn,
            "trait" => TokenKind::KwTrait,
            "impl" => TokenKind::KwImpl,
            "struct" => TokenKind::KwStruct,
            "enum" => TokenKind::KwEnum,
            "type" => TokenKind::KwType,
            "where" => TokenKind::Where,
            "const" => TokenKind::KwConst,
            "extern" => TokenKind::KwExtern,
            "export" => TokenKind::KwExport,
            "comptime" => TokenKind::Comptime,
            "kernel" => TokenKind::Kernel,
            "fn" => TokenKind::KwFn,
            "cap" => TokenKind::KwCap,
            "let" => TokenKind::KwLet,
            "var" => TokenKind::KwVar,
            "inout" => TokenKind::KwInout,
            "sink" => TokenKind::KwSink,
            "copy" => TokenKind::KwCopy,
            "if" => TokenKind::KwIf,
            "else" => TokenKind::KwElse,
            "match" => TokenKind::KwMatch,
            "while" => TokenKind::KwWhile,
            "loop" => TokenKind::KwLoop,
            "for" => TokenKind::KwFor,
            "in" => TokenKind::KwIn,
            "return" => TokenKind::KwReturn,
            "break" => TokenKind::KwBreak,
            "continue" => TokenKind::KwContinue,
            "as" => TokenKind::KwAs,
            "true" => TokenKind::KwTrue,
            "false" => TokenKind::KwFalse,
            "Slice" => TokenKind::KwSlice,
            "MutSlice" => TokenKind::KwMutSlice,
            "RootCap" => TokenKind::KwRootCap,
            other => TokenKind::Ident(other.to_string()),
        };
        Token {
            kind,
            span: self.span(start, self.pos),
        }
    }

    fn lex_int_lit(&mut self) -> Option<Token> {
        let start = self.pos;
        let is_hex = self.peek_byte() == Some(b'0') && self.peek_byte_at(1) == Some(b'x');

        let digits_start = if is_hex {
            self.pos += 2;
            self.pos
        } else {
            start
        };

        while let Some(b) = self.peek_byte() {
            let valid_digit = if is_hex {
                b.is_ascii_hexdigit() || b == b'_'
            } else {
                b.is_ascii_digit() || b == b'_'
            };
            if valid_digit {
                self.pos += 1;
            } else {
                break;
            }
        }
        let digits_end = self.pos;

        // Consume any trailing identifier characters as the suffix so malformed
        // literals like `123abc` or `0x1g` fail cleanly with E0105.
        let suffix_start = self.pos;
        while let Some(b) = self.peek_byte() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let suffix_end = self.pos;
        let span = self.span(start, self.pos);

        let raw_digits = &self.src[digits_start..digits_end];
        let mut clean_digits = String::with_capacity(raw_digits.len());
        for b in raw_digits.bytes() {
            if b != b'_' {
                clean_digits.push(char::from(b));
            }
        }

        if clean_digits.is_empty() {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0105_INVALID_INT_LITERAL,
                span,
                "invalid integer literal: missing digits",
            ));
            return None;
        }

        let radix = if is_hex { 16 } else { 10 };
        let Ok(value) = u128::from_str_radix(&clean_digits, radix) else {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0105_INVALID_INT_LITERAL,
                span,
                "integer literal overflows 128-bit range",
            ));
            return None;
        };

        let raw_suffix = &self.src[suffix_start..suffix_end];
        let suffix = if raw_suffix.is_empty() {
            None
        } else if let Some(prim) = parse_int_prim(raw_suffix) {
            Some(prim)
        } else {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0105_INVALID_INT_LITERAL,
                span,
                format!("unknown integer literal suffix `{raw_suffix}`"),
            ));
            return None;
        };

        if let Some(prim) = suffix {
            let max_allowed = match prim {
                IntPrim::U8 => u128::from(u8::MAX),
                IntPrim::U16 => u128::from(u16::MAX),
                IntPrim::U32 => u128::from(u32::MAX),
                IntPrim::U64 | IntPrim::Usize => u128::from(u64::MAX),
                // Allow abs(MIN) here so unary `-` can fold onto `IntLit` in the parser.
                // Positive values exceeding MAX are rejected by the parser.
                IntPrim::I8 => 1u128 << 7,
                IntPrim::I16 => 1u128 << 15,
                IntPrim::I32 => 1u128 << 31,
                IntPrim::I64 | IntPrim::Isize => 1u128 << 63,
            };
            if value > max_allowed {
                self.diags.push(Diagnostic::error(
                    ErrorCode::E0105_INVALID_INT_LITERAL,
                    span,
                    format!("integer literal out of range for `{}`", prim.as_str()),
                ));
                return None;
            }
        }

        Some(Token {
            kind: TokenKind::IntLit { value, suffix },
            span,
        })
    }

    fn lex_byte_lit(&mut self) -> Option<Token> {
        let start = self.pos;
        self.pos += 2; // consume b'

        let Some(b) = self.peek_byte() else {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0103_UNTERMINATED_LITERAL,
                self.span(start, self.pos),
                "unterminated byte literal",
            ));
            return None;
        };

        if b == b'\n' || b == b'\r' {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0103_UNTERMINATED_LITERAL,
                self.span(start, self.pos),
                "unterminated byte literal",
            ));
            return None;
        }

        if b == b'\'' {
            self.pos += 1;
            self.diags.push(Diagnostic::error(
                ErrorCode::E0102_UNEXPECTED_TOKEN,
                self.span(start, self.pos),
                "empty byte literal",
            ));
            return None;
        }

        let val = if b == b'\\' {
            self.lex_escape(false)
        } else if b.is_ascii() {
            self.pos += 1;
            Some(b)
        } else {
            let esc_start = self.pos;
            if let Some(ch) = self.rest().chars().next() {
                self.pos += ch.len_utf8();
            }
            self.diags.push(Diagnostic::error(
                ErrorCode::E0104_INVALID_ESCAPE,
                self.span(esc_start, self.pos),
                "non-ASCII character in byte literal; use `\\xHH` escape",
            ));
            None
        };

        if let Some(b'\'') = self.peek_byte() {
            self.pos += 1;
            val.map(|byte| Token {
                kind: TokenKind::ByteLit(byte),
                span: self.span(start, self.pos),
            })
        } else {
            // Consume until closing quote or line break/EOF to recover cleanly.
            while let Some(c) = self.peek_byte() {
                if c == b'\'' {
                    self.pos += 1;
                    break;
                }
                if c == b'\n' || c == b'\r' {
                    break;
                }
                self.pos += 1;
            }
            self.diags.push(Diagnostic::error(
                ErrorCode::E0103_UNTERMINATED_LITERAL,
                self.span(start, self.pos),
                "unterminated byte literal",
            ));
            None
        }
    }

    fn lex_byte_str_lit(&mut self) -> Option<Token> {
        let start = self.pos;
        self.pos += 2; // consume b"
        let mut bytes = Vec::new();
        let mut ok = true;

        loop {
            let Some(b) = self.peek_byte() else {
                self.diags.push(Diagnostic::error(
                    ErrorCode::E0103_UNTERMINATED_LITERAL,
                    self.span(start, self.pos),
                    "unterminated byte string literal",
                ));
                return None;
            };

            match b {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\n' => {
                    self.diags.push(Diagnostic::error(
                        ErrorCode::E0103_UNTERMINATED_LITERAL,
                        self.span(start, self.pos),
                        "unterminated byte string literal",
                    ));
                    return None;
                }
                b'\\' => {
                    if let Some(esc) = self.lex_escape(true) {
                        bytes.push(esc);
                    } else {
                        ok = false;
                    }
                }
                c if c.is_ascii() => {
                    self.pos += 1;
                    bytes.push(c);
                }
                _ => {
                    let ch_start = self.pos;
                    if let Some(ch) = self.rest().chars().next() {
                        self.pos += ch.len_utf8();
                    }
                    self.diags.push(Diagnostic::error(
                        ErrorCode::E0104_INVALID_ESCAPE,
                        self.span(ch_start, self.pos),
                        "non-ASCII character in byte string literal; use `\\xHH` escape",
                    ));
                    ok = false;
                }
            }
        }

        if ok {
            Some(Token {
                kind: TokenKind::ByteStrLit(bytes),
                span: self.span(start, self.pos),
            })
        } else {
            None
        }
    }

    fn lex_str_lit(&mut self) -> Option<Token> {
        let start = self.pos;
        self.pos += 1; // consume opening "
        let mut out = String::new();
        let mut ok = true;

        loop {
            let Some(b) = self.peek_byte() else {
                self.diags.push(Diagnostic::error(
                    ErrorCode::E0103_UNTERMINATED_LITERAL,
                    self.span(start, self.pos),
                    "unterminated string literal",
                ));
                return None;
            };

            match b {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\n' => {
                    self.diags.push(Diagnostic::error(
                        ErrorCode::E0103_UNTERMINATED_LITERAL,
                        self.span(start, self.pos),
                        "unterminated string literal",
                    ));
                    return None;
                }
                b'\\' => {
                    if let Some(esc) = self.lex_escape(true) {
                        if esc.is_ascii() {
                            out.push(char::from(esc));
                        } else {
                            ok = false;
                        }
                    } else {
                        ok = false;
                    }
                }
                _ => {
                    let Some(ch) = self.rest().chars().next() else {
                        break;
                    };
                    self.pos += ch.len_utf8();
                    out.push(ch);
                }
            }
        }

        if ok {
            Some(Token {
                kind: TokenKind::StrLit(out),
                span: self.span(start, self.pos),
            })
        } else {
            None
        }
    }

    fn lex_escape(&mut self, is_string: bool) -> Option<u8> {
        let esc_start = self.pos;
        self.pos += 1; // consume '\'
        let Some(b) = self.peek_byte() else {
            self.diags.push(Diagnostic::error(
                ErrorCode::E0103_UNTERMINATED_LITERAL,
                self.span(esc_start, self.pos),
                "unterminated escape sequence",
            ));
            return None;
        };

        match b {
            b'n' => {
                self.pos += 1;
                Some(b'\n')
            }
            b'r' => {
                self.pos += 1;
                Some(b'\r')
            }
            b't' => {
                self.pos += 1;
                Some(b'\t')
            }
            b'\\' => {
                self.pos += 1;
                Some(b'\\')
            }
            b'0' => {
                self.pos += 1;
                Some(0)
            }
            b'\'' if !is_string => {
                self.pos += 1;
                Some(b'\'')
            }
            b'"' if is_string => {
                self.pos += 1;
                Some(b'"')
            }
            b'x' => {
                self.pos += 1;
                let h1 = self.peek_byte().and_then(hex_val);
                let h2 = self.peek_byte_at(1).and_then(hex_val);
                if let (Some(hi), Some(lo)) = (h1, h2) {
                    self.pos += 2;
                    Some((hi << 4) | lo)
                } else {
                    // Advance over up to 2 non-quote/non-newline chars for clean recovery.
                    for _ in 0..2 {
                        match self.peek_byte() {
                            Some(b'\'' | b'"' | b'\n' | b'\r') | None => break,
                            Some(_) => {
                                if let Some(ch) = self.rest().chars().next() {
                                    self.pos += ch.len_utf8();
                                }
                            }
                        }
                    }
                    self.diags.push(Diagnostic::error(
                        ErrorCode::E0104_INVALID_ESCAPE,
                        self.span(esc_start, self.pos),
                        "invalid hex escape; expected `\\xHH` with two hex digits",
                    ));
                    None
                }
            }
            _ => {
                if let Some(ch) = self.rest().chars().next() {
                    self.pos += ch.len_utf8();
                }
                self.diags.push(Diagnostic::error(
                    ErrorCode::E0104_INVALID_ESCAPE,
                    self.span(esc_start, self.pos),
                    format!(
                        "invalid escape sequence `{}`",
                        &self.src[esc_start..self.pos]
                    ),
                ));
                None
            }
        }
    }

    fn lex_punct(&mut self) -> Option<Token> {
        let start = self.pos;
        let b = self.peek_byte()?;
        let next = self.peek_byte_at(1);

        let (kind, len) = match (b, next) {
            (b':', Some(b':')) => (TokenKind::ColonColon, 2),
            (b'.', Some(b'.')) => (TokenKind::DotDot, 2),
            (b'-', Some(b'>')) => (TokenKind::Arrow, 2),
            (b'=', Some(b'>')) => (TokenKind::FatArrow, 2),
            (b'=', Some(b'=')) => (TokenKind::EqEq, 2),
            (b'!', Some(b'=')) => (TokenKind::BangEq, 2),
            (b'<', Some(b'=')) => (TokenKind::LtEq, 2),
            (b'<', Some(b'<')) => (TokenKind::Shl, 2),
            (b'>', Some(b'=')) => (TokenKind::GtEq, 2),
            (b'>', Some(b'>')) => (TokenKind::Shr, 2),
            (b'&', Some(b'&')) => (TokenKind::AmpAmp, 2),
            (b'|', Some(b'|')) => (TokenKind::PipePipe, 2),
            (b'(', _) => (TokenKind::LParen, 1),
            (b')', _) => (TokenKind::RParen, 1),
            (b'{', _) => (TokenKind::LBrace, 1),
            (b'}', _) => (TokenKind::RBrace, 1),
            (b'[', _) => (TokenKind::LBracket, 1),
            (b']', _) => (TokenKind::RBracket, 1),
            (b',', _) => (TokenKind::Comma, 1),
            (b';', _) => (TokenKind::Semi, 1),
            (b':', _) => (TokenKind::Colon, 1),
            (b'.', _) => (TokenKind::Dot, 1),
            (b'@', _) => (TokenKind::At, 1),
            (b'?', _) => (TokenKind::Question, 1),
            (b'=', _) => (TokenKind::Eq, 1),
            (b'<', _) => (TokenKind::Lt, 1),
            (b'>', _) => (TokenKind::Gt, 1),
            (b'+', _) => (TokenKind::Plus, 1),
            (b'-', _) => (TokenKind::Minus, 1),
            (b'*', _) => (TokenKind::Star, 1),
            (b'/', _) => (TokenKind::Slash, 1),
            (b'%', _) => (TokenKind::Percent, 1),
            (b'&', _) => (TokenKind::Amp, 1),
            (b'^', _) => (TokenKind::Caret, 1),
            (b'|', _) => (TokenKind::Pipe, 1),
            (b'~', _) => (TokenKind::Tilde, 1),
            (b'!', _) => (TokenKind::Bang, 1),
            _ => return None,
        };

        self.pos += len;
        Some(Token {
            kind,
            span: self.span(start, self.pos),
        })
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn parse_int_prim(name: &str) -> Option<IntPrim> {
    match name {
        "u8" => Some(IntPrim::U8),
        "u16" => Some(IntPrim::U16),
        "u32" => Some(IntPrim::U32),
        "u64" => Some(IntPrim::U64),
        "usize" => Some(IntPrim::Usize),
        "i8" => Some(IntPrim::I8),
        "i16" => Some(IntPrim::I16),
        "i32" => Some(IntPrim::I32),
        "isize" => Some(IntPrim::Isize),
        "i64" => Some(IntPrim::I64),
        _ => None,
    }
}
