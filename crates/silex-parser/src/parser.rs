//! LL(1) + Pratt canonical parser for Silex v0.1.

use silex_ast::ProcHandle::{PipePair, PipeRead, PipeWrite, ProcessHandle};
use silex_ast::{
    BaseType, BaseTypeKind, BinOp, Block, CallArg, CapKind, ConstDecl, ElseBranch, EnumDecl,
    EnumVariant, ExportFnDecl, Expr, ExprKind, ExternBlock, ExternFnDecl, FnDecl, Ident,
    ImportDecl, IntPrim, Literal, MatchArm, MemorySpace, Module, NodeIdGen, Param, ParamMode,
    Pattern, PatternKind, PrimType, SpacedType, Stmt, StmtKind, StructDecl, StructField,
    StructFieldInit, StructFieldPattern, TopItem, TypeAlias, UnOp,
};
use silex_ast::{GenericParam, depth::Bounded};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};

use crate::lexer::{Token, TokenKind, parse_int_prim};

/// Parse a lexed token stream into a canonical [`Module`] AST.
pub fn parse_tokens(tokens: Vec<Token>, diags: &mut DiagBag) -> Option<Module> {
    parse_configured(tokens, diags, None)
}
pub struct Settings<'a> {
    pub config: &'a std::collections::BTreeMap<String, Literal>,
    pub aliases: &'a std::collections::BTreeMap<String, String>,
}
pub fn parse_configured(
    tokens: Vec<Token>,
    diags: &mut DiagBag,
    settings: Option<Settings<'_>>,
) -> Option<Module> {
    // Scan even tokens that recovery would discard. Exclude the outer item body.
    let mut stack = Vec::new();
    let mut in_method_container = false;
    for t in &tokens {
        if stack.is_empty() {
            in_method_container =
                matches!(t.kind, TokenKind::KwImpl | TokenKind::KwTrait) || in_method_container;
        }

        match t.kind {
            TokenKind::LBrace | TokenKind::LParen | TokenKind::LBracket => {
                stack.push(&t.kind);
                if stack.len()
                    > crate::MAX_PARSE_DEPTH
                        + usize::from(matches!(stack.first(), Some(TokenKind::LBrace)))
                        + usize::from(
                            in_method_container && matches!(stack.get(1), Some(TokenKind::LBrace)),
                        )
                {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
                        t.span,
                        "delimiter nesting exceeds 128",
                    ));
                    return None;
                }
            }
            TokenKind::RBrace | TokenKind::RParen | TokenKind::RBracket => {
                stack.pop();
                if stack.is_empty() && matches!(t.kind, TokenKind::RBrace) {
                    in_method_container = false;
                }
            }
            _ => {}
        }
    }
    // Debug builds have large Pratt frames. Bound stack storage independently of input.
    let span = tokens.first().map_or(Span::dummy(), |t| t.span);
    let result = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn_scoped(scope, || parse_checked(tokens, diags, settings))
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
    });
    result.unwrap_or_else(|_| {
        diags.push(Diagnostic::error(
            ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
            span,
            "could not reserve bounded parser stack",
        ));
        None
    })
}
fn parse_checked(
    tokens: Vec<Token>,
    diags: &mut DiagBag,
    settings: Option<Settings<'_>>,
) -> Option<Module> {
    let mut parser = Parser {
        settings,
        standard_module: false,
        contract_post: None,
        depth: 0,
        tokens,
        dispatch: std::collections::BTreeMap::new(),
        tuples: std::collections::BTreeMap::new(),
        pos: 0,
        ids: NodeIdGen::new(),
        diags,
    };
    let module = parser.parse_module();
    if !module.bounded() {
        parser.limit();
    }
    if parser.diags.has_errors() {
        None
    } else {
        Some(module)
    }
}

struct Parser<'a> {
    settings: Option<Settings<'a>>,
    standard_module: bool,
    contract_post: Option<bool>,
    depth: usize,
    dispatch: std::collections::BTreeMap<String, (usize, usize, Span)>,
    tuples: std::collections::BTreeMap<usize, Span>,
    tokens: Vec<Token>,
    pos: usize,
    ids: NodeIdGen,
    diags: &'a mut DiagBag,
}

impl Parser<'_> {
    fn limit(&mut self) {
        self.error(
            ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
            self.current_span(),
            "syntax tree nesting exceeds 128",
        );
        self.pos = self.tokens.len() - 1;
    }
    fn descend(&mut self, f: impl FnOnce(&mut Self) -> Expr) -> Expr {
        if self.depth > crate::MAX_PARSE_DEPTH {
            self.limit();
            return Expr {
                id: self.ids.next_id(),
                span: self.current_span(),
                kind: ExprKind::Unit,
            };
        }
        self.depth += 1;
        let result = f(self);
        self.depth -= 1;
        result
    }

    // ------------------------------------------------------------------
    // Token navigation helpers
    // ------------------------------------------------------------------

    fn current(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("EOF token present"))
    }

    fn peek(&self) -> &TokenKind {
        &self.current().kind
    }

    fn peek_at(&self, offset: usize) -> &TokenKind {
        self.tokens
            .get(self.pos + offset)
            .map_or(&TokenKind::Eof, |t| &t.kind)
    }

    fn current_span(&self) -> Span {
        self.current().span
    }

    fn is_eof(&self) -> bool {
        matches!(self.peek(), TokenKind::Eof)
    }

    fn bump(&mut self) -> Token {
        let tok = self.current().clone();
        if self.pos < self.tokens.len().saturating_sub(1) {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, expected: &TokenKind) -> Option<Token> {
        if self.peek() == expected {
            Some(self.bump())
        } else {
            None
        }
    }

    fn expect(&mut self, expected: &TokenKind, code: ErrorCode) -> Option<Token> {
        if self.peek() == expected {
            Some(self.bump())
        } else {
            let span = self.current_span();
            let got = self.peek().describe();
            let want = expected.describe();
            self.diags.push(Diagnostic::error(
                code,
                span,
                format!("expected {want}, found {got}"),
            ));
            None
        }
    }

    fn field_ident(&mut self, code: ErrorCode) -> Option<Ident> {
        if let Some(token) = self.eat(&TokenKind::KwCap) {
            return Some(Ident {
                name: "cap".into(),
                span: token.span,
            });
        }
        self.expect_ident(code, "field name")
    }

    fn expect_ident(&mut self, code: ErrorCode, what: &str) -> Option<Ident> {
        if let TokenKind::Ident(_) = self.peek() {
            let tok = self.bump();
            if let TokenKind::Ident(name) = tok.kind {
                Some(Ident {
                    name,
                    span: tok.span,
                })
            } else {
                None
            }
        } else {
            let span = self.current_span();
            let got = self.peek().describe();
            self.diags.push(Diagnostic::error(
                code,
                span,
                format!("expected {what}, found {got}"),
            ));
            None
        }
    }

    fn dummy_ident(&self) -> Ident {
        Ident {
            name: String::new(),
            span: self.current_span(),
        }
    }

    fn error(&mut self, code: ErrorCode, span: Span, msg: impl Into<String>) {
        self.diags.push(Diagnostic::error(code, span, msg));
    }

    fn is_top_item_sync(&self) -> bool {
        matches!(
            self.peek(),
            TokenKind::KwImport
                | TokenKind::KwPub
                | TokenKind::KwRepr
                | TokenKind::KwLinear
                | TokenKind::KwImpl
                | TokenKind::KwTrait
                | TokenKind::KwStruct
                | TokenKind::KwEnum
                | TokenKind::KwType
                | TokenKind::KwConst
                | TokenKind::KwExtern
                | TokenKind::KwExport
                | TokenKind::KwFn
                | TokenKind::Eof
        )
    }

    fn sync_top_item(&mut self) {
        while !self.is_top_item_sync() {
            self.bump();
        }
    }

    fn sync_stmt(&mut self) {
        while !self.is_eof() {
            match self.peek() {
                TokenKind::Semi => {
                    self.bump();
                    break;
                }
                TokenKind::RBrace
                | TokenKind::KwLet
                | TokenKind::KwVar
                | TokenKind::KwReturn
                | TokenKind::KwBreak
                | TokenKind::KwContinue
                | TokenKind::KwPub
                | TokenKind::KwRepr
                | TokenKind::KwLinear
                | TokenKind::KwImpl
                | TokenKind::KwTrait
                | TokenKind::KwStruct
                | TokenKind::KwEnum
                | TokenKind::KwType
                | TokenKind::KwConst
                | TokenKind::KwExtern
                | TokenKind::KwExport
                | TokenKind::KwFn
                | TokenKind::KwImport => break,
                _ => {
                    self.bump();
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Module & top-level items
    // ------------------------------------------------------------------

    fn parse_module(&mut self) -> Module {
        let start = self.current_span();
        let mod_path = if self.eat(&TokenKind::KwModule).is_some() {
            self.parse_module_path()
        } else {
            let span = self.current_span();
            let got = self.peek().describe();
            self.error(
                ErrorCode::E0106_EXPECTED_ITEM,
                span,
                format!("expected `module` declaration, found {got}"),
            );
            Vec::new()
        };

        self.standard_module = mod_path.first().is_some_and(|id| id.name == "std");
        let mut imports = Vec::new();
        while matches!(self.peek(), TokenKind::KwImport) {
            let before = self.pos;
            if let Some(imp) = self.parse_import_decl() {
                imports.push(imp);
            } else if self.pos == before {
                self.bump();
            }
        }

        let mut items = Vec::new();
        while !self.is_eof() {
            let before = self.pos;
            if matches!(self.peek(), TokenKind::KwImport) {
                let span = self.current_span();
                self.error(
                    ErrorCode::E0106_EXPECTED_ITEM,
                    span,
                    "`import` declarations must appear before top-level items",
                );
                let _ = self.parse_import_decl();
            } else if let Some(item) = self.parse_top_item() {
                items.push(item);
            } else {
                self.sync_top_item();
            }
            if self.pos == before && !self.is_eof() {
                self.bump();
            }
        }

        // Like tuples, closed dispatch types use inaccessible nominal names.
        // The leading trait arguments are phantom. Only members occupy storage.
        for (key, &(offset, n, span)) in &self.dispatch {
            let type_params = (0..offset + n)
                .map(|i| GenericParam {
                    name: format!("T{i}"),
                    span,
                    is_const: false,
                    bounds: vec![],
                })
                .collect();
            let variants = (offset..offset + n)
                .map(|i| EnumVariant {
                    id: self.ids.next_id(),
                    span,
                    name: Ident {
                        name: format!("$V{i}"),
                        span,
                    },
                    fields: vec![BaseType {
                        span,
                        kind: BaseTypeKind::Named {
                            name: Ident {
                                name: format!("T{i}"),
                                span,
                            },
                            args: vec![],
                        },
                    }],
                })
                .collect();
            items.push(TopItem::Enum(EnumDecl {
                id: self.ids.next_id(),
                is_pub: false,
                repr_int: None,
                is_linear: false,
                name: Ident {
                    name: key.clone(),
                    span,
                },
                type_params,
                variants,
                span,
            }));
        }
        // Tuple syntax shares generic struct typing, layout, and ownership rules.
        // The '$' prefix is not a source identifier.
        for (&arity, &span) in &self.tuples {
            let type_params: Vec<_> = (0..arity)
                .map(|i| Ident {
                    name: format!("T{i}"),
                    span,
                })
                .collect();
            let fields = type_params
                .iter()
                .enumerate()
                .map(|(i, t)| StructField {
                    id: self.ids.next_id(),
                    is_pub: true,
                    name: Ident {
                        name: i.to_string(),
                        span,
                    },
                    ty: SpacedType {
                        base: BaseType {
                            kind: BaseTypeKind::Named {
                                name: t.clone(),
                                args: vec![],
                            },
                            span,
                        },
                        space: None,
                        span,
                    },
                    span,
                })
                .collect();
            items.push(TopItem::Struct(StructDecl {
                constraint: None,
                id: self.ids.next_id(),
                is_pub: false,
                is_repr_c: false,
                is_scoped: false,
                alignment: None,
                is_linear: false,
                name: Ident {
                    name: format!("$tuple{arity}"),
                    span,
                },
                type_params: type_params
                    .into_iter()
                    .map(|n| GenericParam {
                        bounds: vec![],
                        name: n.name,
                        span: n.span,
                        is_const: false,
                    })
                    .collect(),
                fields,
                span,
            }));
        }
        let end = self.current_span();
        Module {
            id: self.ids.next_id(),
            path: mod_path,
            imports,
            items,
            span: start.merge(end),
        }
    }

    fn parse_module_path(&mut self) -> Vec<Ident> {
        let mut segments = Vec::new();
        let Some(first) = self.expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "module path") else {
            return segments;
        };
        segments.push(first);
        while self.eat(&TokenKind::Dot).is_some() {
            if let Some(seg) =
                self.expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "module path segment")
            {
                segments.push(seg);
            } else {
                break;
            }
        }
        segments
    }

    fn parse_import_decl(&mut self) -> Option<ImportDecl> {
        let start = self.expect(&TokenKind::KwImport, ErrorCode::E0106_EXPECTED_ITEM)?;
        let path = self.parse_module_path();
        if self
            .expect(&TokenKind::LBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .is_none()
        {
            self.sync_top_item();
            return None;
        }

        let mut names = Vec::new();
        while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
            let before = self.pos;
            if let Some(name) = self.expect_ident(ErrorCode::E0102_UNEXPECTED_TOKEN, "import name")
            {
                names.push(name);
            } else {
                break;
            }
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
            if self.pos == before {
                break;
            }
        }

        if names.is_empty() {
            self.error(
                ErrorCode::E0102_UNEXPECTED_TOKEN,
                self.current_span(),
                "expected at least one imported name inside `{ ... }`",
            );
        }

        let end = self
            .expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or_else(|| self.current_span(), |t| t.span);

        self.eat(&TokenKind::Semi);
        Some(ImportDecl {
            id: self.ids.next_id(),
            path,
            names,
            span: start.span.merge(end),
        })
    }

    fn parse_top_item(&mut self) -> Option<TopItem> {
        let start = self.current_span();

        match self.peek() {
            TokenKind::Ident(s) if s == "test" => {
                self.bump();
                let TokenKind::StrLit(name) = self.peek().clone() else {
                    self.error(
                        ErrorCode::E0224_TEST_SIGNATURE,
                        self.current_span(),
                        "expected a quoted test name",
                    );
                    return None;
                };
                self.bump();
                let params = if matches!(self.peek(), TokenKind::LParen) {
                    self.parse_param_list(false)
                } else {
                    vec![]
                };
                if !matches!(self.peek(), TokenKind::LBrace) {
                    self.error(
                        ErrorCode::E0224_TEST_SIGNATURE,
                        self.current_span(),
                        "expected test body",
                    );
                    return None;
                }
                let body = self.parse_block();
                return Some(TopItem::Test(silex_ast::TestDecl {
                    params,
                    id: self.ids.next_id(),
                    name,
                    span: start.merge(body.span),
                    body,
                }));
            }
            TokenKind::KwExport => {
                return self.parse_export_fn(start).map(TopItem::ExportFn);
            }
            TokenKind::KwExtern => {
                return self.parse_extern_block(start).map(TopItem::ExternBlock);
            }
            _ => {}
        }

        let is_pub = self.eat(&TokenKind::KwPub).is_some();

        if self.eat(&TokenKind::KwTrait).is_some() {
            let name = self.expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "trait name")?;
            let type_params = self.parse_type_params(false);
            self.expect(&TokenKind::LBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
            let mut methods = vec![];
            let mut consts = vec![];
            let mut assoc_types = vec![];
            loop {
                if let Some(tok) = self.eat(&TokenKind::KwType) {
                    let name =
                        self.expect_ident(ErrorCode::E0108_EXPECTED_TYPE, "associated type name")?;
                    let mut bounds = vec![];
                    if self.eat(&TokenKind::Colon).is_some() {
                        loop {
                            let bound = self.trait_bound();
                            if !bound.equalities.is_empty()
                                || matches!(self.peek(), TokenKind::ColonColon)
                            {
                                self.error(
                                    ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION,
                                    bound.span,
                                    "unsupported associated type bound",
                                );
                            }
                            bounds.push(bound);
                            if self.eat(&TokenKind::Plus).is_none() {
                                break;
                            }
                        }
                    }
                    let end = self.expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
                    assoc_types.push(silex_ast::TraitAssocType {
                        name: name.name,
                        bounds,
                        span: tok.span.merge(end.span),
                    });
                    continue;
                }
                if let Some(tok) = self.eat(&TokenKind::KwConst) {
                    let name =
                        self.expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "constant name")?;
                    self.expect(&TokenKind::Colon, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
                    let ty = self.parse_base_type();
                    self.reject_projection(&ty);
                    let end = self.expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
                    consts.push(silex_ast::TraitConst {
                        name,
                        ty,
                        span: tok.span.merge(end.span),
                    });
                    continue;
                }
                let Some(tok) = self.eat(&TokenKind::KwFn) else {
                    break;
                };
                let name = self.expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "method name")?;
                let type_params = self.parse_type_params(true);
                let params = self.parse_param_list(true);
                self.check_receiver(&params, name.span);
                let ret = self.parse_optional_ret_type();
                let return_refinement = (ret.is_some() && self.eat(&TokenKind::Where).is_some())
                    .then(|| Box::new(self.parse_expr_no_struct()));
                if return_refinement.is_some()
                    && params.first().is_some_and(|p| p.name.name == "self")
                {
                    self.error(
                        ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                        name.span,
                        "use ensures result on receiver methods",
                    );
                }
                let (requires, ensures, _) = self.parse_contracts(false);
                let body = matches!(self.peek(), TokenKind::LBrace).then(|| self.parse_block());
                let end = if let Some(b) = &body {
                    b.span
                } else {
                    self.expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN)?
                        .span
                };
                methods.push(silex_ast::TraitMethodSig {
                    type_params,
                    return_refinement,
                    requires,
                    ensures,
                    body,
                    name,
                    params,
                    ret,
                    span: tok.span.merge(end),
                });
            }
            let end = self.expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
            return Some(TopItem::Trait(silex_ast::TraitDecl {
                is_pub,
                name,
                type_params,
                consts,
                assoc_types,
                methods,
                span: start.merge(end.span),
            }));
        }
        if !is_pub && self.eat(&TokenKind::KwImpl).is_some() {
            // A bracketed impl head immediately before the body is an array.
            // Let coherence diagnose the non-nominal target.
            let type_params = if self.generic_suffix_before(&[TokenKind::LBrace]) {
                Vec::new()
            } else {
                self.parse_type_params(true)
            };
            let head = self.parse_base_type();
            self.reject_projection(&head);
            let (trait_ref, target) = if self.eat(&TokenKind::KwFor).is_some() {
                if !matches!(head.kind, BaseTypeKind::Named { .. }) {
                    self.error(
                        ErrorCode::E0108_EXPECTED_TYPE,
                        head.span,
                        "expected trait name",
                    );
                }
                (Some(head), self.parse_base_type())
            } else {
                (None, head)
            };
            self.reject_projection(&target);
            self.expect(&TokenKind::LBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
            let mut methods = vec![];
            let mut consts = vec![];
            let mut assoc_types = vec![];
            while matches!(self.peek(), TokenKind::KwFn)
                || (trait_ref.is_some() && matches!(self.peek(), TokenKind::KwType))
                || (trait_ref.is_some() && matches!(self.peek(), TokenKind::KwConst))
                || (trait_ref.is_none() && matches!(self.peek(), TokenKind::KwPub))
            {
                if let Some(tok) = self.eat(&TokenKind::KwType) {
                    let name =
                        self.expect_ident(ErrorCode::E0108_EXPECTED_TYPE, "associated type name")?;
                    self.expect(&TokenKind::Eq, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
                    let ty = self.parse_spaced_type();
                    if ty.space.is_some() {
                        self.error(
                            ErrorCode::E0406_SPACE_ON_TYPE_PARAM,
                            ty.span,
                            "associated types must be unspaced",
                        );
                    }
                    let end = self.expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
                    assoc_types.push(silex_ast::AssocBinding {
                        name,
                        ty,
                        span: tok.span.merge(end.span),
                    });
                    continue;
                }
                if matches!(self.peek(), TokenKind::KwConst) {
                    consts.push(self.parse_const_decl(self.current_span(), false)?);
                    continue;
                }
                let start = self.current_span();
                let public = self.eat(&TokenKind::KwPub).is_some();
                if !matches!(self.peek(), TokenKind::KwFn) {
                    self.error(
                        ErrorCode::E0102_UNEXPECTED_TOKEN,
                        self.current_span(),
                        "expected `fn` after `pub` in impl block",
                    );
                    break;
                }
                let f = self.parse_fn_decl(start, public, true)?;
                if trait_ref.is_some() {
                    self.check_receiver(&f.params, f.span);
                }
                methods.push(f);
            }
            let end = self.expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
            return Some(TopItem::Impl(silex_ast::ImplDecl {
                type_params,
                trait_ref,
                target,
                consts,
                assoc_types,
                methods,
                span: start.merge(end.span),
            }));
        }
        // Reject `pub export` and `pub extern` but recover cleanly.
        if is_pub {
            match self.peek() {
                TokenKind::KwExport => {
                    self.error(
                        ErrorCode::E0106_EXPECTED_ITEM,
                        self.current_span(),
                        "`export \"C\"` functions cannot be preceded by `pub`",
                    );
                    return self.parse_export_fn(start).map(TopItem::ExportFn);
                }
                TokenKind::KwExtern => {
                    self.error(
                        ErrorCode::E0106_EXPECTED_ITEM,
                        self.current_span(),
                        "`extern \"C\"` blocks cannot be preceded by `pub`",
                    );
                    return self.parse_extern_block(start).map(TopItem::ExternBlock);
                }
                _ => {}
            }
        }

        let mut repr = None;
        let mut alignment = None;
        let mut is_scoped = false;
        let mut saw_align = false;
        loop {
            let attributed = self.eat(&TokenKind::At).is_some();
            if matches!(self.peek(), TokenKind::KwRepr) {
                if repr.is_some() {
                    self.error(
                        ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                        start,
                        "duplicate repr attribute",
                    );
                }
                if attributed
                    && !(matches!(self.peek_at(1), TokenKind::LParen)
                        && matches!(self.peek_at(2),TokenKind::Ident(n) if n=="C" || parse_int_prim(n).is_some())
                        && matches!(self.peek_at(3), TokenKind::RParen))
                {
                    self.error(
                        ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                        start,
                        "expected @repr(C) or an integer representation",
                    );
                }
                repr = self.parse_optional_repr();
            } else if attributed && matches!(self.peek(), TokenKind::Ident(n) if n=="scoped") {
                self.bump();
                if is_scoped {
                    self.error(
                        ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                        start,
                        "duplicate @scoped",
                    );
                }
                is_scoped = true;
            } else if attributed && matches!(self.peek(), TokenKind::Ident(n) if n == "align") {
                self.bump();
                self.expect(&TokenKind::LParen, ErrorCode::E0807_INVALID_LAYOUT_ATTR)?;
                let value = match self.peek().clone() {
                    TokenKind::IntLit {
                        value,
                        suffix: None,
                    } if value > 0 && value <= 4096 && value.is_power_of_two() => {
                        self.bump();
                        u64::try_from(value).unwrap()
                    }
                    _ => {
                        self.error(
                            ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                            self.current_span(),
                            "alignment must be a power of two from 1 through 4096",
                        );
                        return None;
                    }
                };
                self.expect(&TokenKind::RParen, ErrorCode::E0807_INVALID_LAYOUT_ATTR)?;
                alignment = Some(value);
                if saw_align {
                    self.error(
                        ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                        start,
                        "duplicate align attribute",
                    );
                }
                saw_align = true;
            } else {
                if attributed {
                    self.error(
                        ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                        start,
                        "unknown layout attribute",
                    );
                    return None;
                }
                break;
            }
        }
        let has_layout_attr = is_scoped || saw_align || matches!(repr, Some(ReprAttr::C));
        let is_pub = is_pub
            || ((has_layout_attr || repr.is_some()) && self.eat(&TokenKind::KwPub).is_some());
        let is_linear = self.eat(&TokenKind::KwLinear).is_some();
        if is_scoped && is_linear {
            self.error(
                ErrorCode::E0307_LINEAR_IN_NON_LINEAR,
                start,
                "scoped structs cannot be linear",
            );
        }
        if is_scoped && repr.is_some() {
            self.error(
                ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                start,
                "scoped structs cannot have a representation attribute",
            );
        }
        if has_layout_attr && !matches!(self.peek(), TokenKind::KwStruct) {
            self.error(
                ErrorCode::E0807_INVALID_LAYOUT_ATTR,
                start,
                "@scoped, C layout and alignment are only supported on structs",
            );
        }
        match self.peek() {
            TokenKind::KwStruct => {
                let is_repr_c = match repr {
                    None => false,
                    Some(ReprAttr::C) => true,
                    Some(ReprAttr::Int(prim)) => {
                        self.error(
                            ErrorCode::E0102_UNEXPECTED_TOKEN,
                            start,
                            format!(
                                "`repr({})` is only valid on enums; structs accept `repr(C)`",
                                prim.as_str()
                            ),
                        );
                        false
                    }
                };
                self.parse_struct_decl(start, is_pub, is_repr_c, alignment, is_linear, is_scoped)
                    .map(TopItem::Struct)
            }
            TokenKind::KwEnum => {
                let repr_int = match repr {
                    None => None,
                    Some(ReprAttr::Int(prim)) => Some(prim),
                    Some(ReprAttr::C) => {
                        self.error(
                            ErrorCode::E0102_UNEXPECTED_TOKEN,
                            start,
                            "`repr(C)` is only valid on structs; enums accept integer `repr(IntPrim)`",
                        );
                        None
                    }
                };
                self.parse_enum_decl(start, is_pub, repr_int, is_linear)
                    .map(TopItem::Enum)
            }
            TokenKind::KwType => {
                if repr.is_some() || is_linear {
                    self.error(
                        ErrorCode::E0106_EXPECTED_ITEM,
                        self.current_span(),
                        "`repr(...)` and `linear` are not allowed on type aliases",
                    );
                }
                self.parse_type_alias(start, is_pub).map(TopItem::TypeAlias)
            }
            TokenKind::KwConst => {
                if repr.is_some() || is_linear {
                    self.error(
                        ErrorCode::E0106_EXPECTED_ITEM,
                        self.current_span(),
                        "`repr(...)` and `linear` are not allowed on constants",
                    );
                }
                self.parse_const_decl(start, is_pub).map(TopItem::Const)
            }
            TokenKind::Comptime | TokenKind::Kernel | TokenKind::KwFn => {
                if repr.is_some() || is_linear {
                    self.error(
                        ErrorCode::E0106_EXPECTED_ITEM,
                        self.current_span(),
                        "`repr(...)` and `linear` are not allowed on functions",
                    );
                }
                self.parse_fn_decl(start, is_pub, false).map(TopItem::Fn)
            }
            _ => {
                let span = self.current_span();
                let got = self.peek().describe();
                self.error(
                    ErrorCode::E0106_EXPECTED_ITEM,
                    span,
                    format!("expected top-level item, found {got}"),
                );
                None
            }
        }
    }

    fn parse_optional_repr(&mut self) -> Option<ReprAttr> {
        self.eat(&TokenKind::KwRepr)?;
        self.expect(&TokenKind::LParen, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
        let attr = match self.peek() {
            TokenKind::Ident(s) if s == "C" => {
                self.bump();
                Some(ReprAttr::C)
            }
            TokenKind::Ident(s) => {
                let maybe_prim = parse_int_prim(s);
                let span = self.current_span();
                if let Some(prim) = maybe_prim {
                    self.bump();
                    Some(ReprAttr::Int(prim))
                } else {
                    let name = s.clone();
                    self.bump();
                    self.error(
                        ErrorCode::E0102_UNEXPECTED_TOKEN,
                        span,
                        format!("invalid `repr({name})`; expected `C` or integer primitive"),
                    );
                    None
                }
            }
            _ => {
                let span = self.current_span();
                let got = self.peek().describe();
                self.error(
                    ErrorCode::E0102_UNEXPECTED_TOKEN,
                    span,
                    format!("expected `C` or integer primitive in `repr(...)`, found {got}"),
                );
                None
            }
        };
        let _ = self.expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN);
        attr
    }

    fn check_receiver(&mut self, params: &[Param], span: Span) {
        if params.is_empty() {
            self.error(
                ErrorCode::E0102_UNEXPECTED_TOKEN,
                span,
                "methods require an explicit first parameter with a mode",
            );
        }
    }
    fn reject_projection(&mut self, ty: &BaseType) {
        match &ty.kind {
            BaseTypeKind::AssocProj { .. } => self.error(
                ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION,
                ty.span,
                "projection is unsupported in this position",
            ),
            BaseTypeKind::Named { args, .. } => {
                for arg in args {
                    self.reject_projection(arg);
                }
            }
            BaseTypeKind::Array { elem, .. }
            | BaseTypeKind::Slice(elem)
            | BaseTypeKind::MutSlice(elem) => self.reject_projection(elem),
            _ => {}
        }
    }
    fn trait_bound(&mut self) -> silex_ast::TraitBound {
        let name = self
            .expect_ident(ErrorCode::E0108_EXPECTED_TYPE, "trait name")
            .unwrap_or_else(|| self.dummy_ident());
        let mut span = name.span;
        let mut args = vec![];
        let mut equalities = vec![];
        if self.eat(&TokenKind::LBracket).is_some() {
            loop {
                if matches!(self.peek(), TokenKind::Ident(_))
                    && matches!(self.peek_at(1), TokenKind::Eq)
                {
                    let member = self
                        .expect_ident(ErrorCode::E0108_EXPECTED_TYPE, "associated type")
                        .unwrap();
                    self.bump();
                    let ty = self.parse_spaced_type();
                    if ty.space.is_some() {
                        self.error(
                            ErrorCode::E0406_SPACE_ON_TYPE_PARAM,
                            ty.span,
                            "associated types must be unspaced",
                        );
                    }
                    equalities.push(silex_ast::AssocBinding {
                        span: member.span.merge(ty.span),
                        name: member,
                        ty,
                    });
                } else {
                    if !equalities.is_empty() {
                        self.error(
                            ErrorCode::E0102_UNEXPECTED_TOKEN,
                            self.current_span(),
                            "positional arguments must precede equality bindings",
                        );
                    }
                    let arg = self.parse_base_type();
                    self.reject_projection(&arg);
                    args.push(arg);
                }
                if self.eat(&TokenKind::Comma).is_none() {
                    break;
                }
            }
            if let Some(end) = self.expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
            {
                span = span.merge(end.span);
            }
        }
        silex_ast::TraitBound {
            reference: BaseType {
                kind: BaseTypeKind::Named { name, args },
                span,
            },
            equalities,
            span,
        }
    }
    fn parse_type_params(&mut self, allow_bounds: bool) -> Vec<GenericParam> {
        if self.eat(&TokenKind::LBracket).is_none() {
            return Vec::new();
        }
        let mut params = Vec::new();
        loop {
            let is_const = self.eat(&TokenKind::KwConst).is_some();
            let Some(name) =
                self.expect_ident(ErrorCode::E0108_EXPECTED_TYPE, "generic parameter name")
            else {
                break;
            };
            if is_const {
                let _ = self.expect(&TokenKind::Colon, ErrorCode::E0108_EXPECTED_TYPE);
                let ty = self.parse_base_type();
                if !matches!(ty.kind, BaseTypeKind::Prim(PrimType::Int(IntPrim::Usize))) {
                    self.error(
                        ErrorCode::E0108_EXPECTED_TYPE,
                        ty.span,
                        "constant parameters require usize",
                    );
                }
            }
            let mut bounds = vec![];
            if !is_const && self.eat(&TokenKind::Colon).is_some() {
                if !allow_bounds {
                    self.error(
                        ErrorCode::E0108_EXPECTED_TYPE,
                        name.span,
                        "trait bounds are allowed only on functions, structs, enums and impls",
                    );
                }
                loop {
                    bounds.push(self.trait_bound());
                    if self.eat(&TokenKind::Plus).is_none() {
                        break;
                    }
                }
            }
            params.push(GenericParam {
                bounds,
                name: name.name,
                span: name.span,
                is_const,
            });
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        let _ = self.expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN);
        params
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "independent source modifiers"
    )]
    fn parse_struct_decl(
        &mut self,
        start: Span,
        is_pub: bool,
        is_repr_c: bool,
        alignment: Option<u64>,
        is_linear: bool,
        is_scoped: bool,
    ) -> Option<StructDecl> {
        self.expect(&TokenKind::KwStruct, ErrorCode::E0106_EXPECTED_ITEM)?;
        let name = self
            .expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "struct name")
            .unwrap_or_else(|| self.dummy_ident());
        let type_params = self.parse_type_params(true);

        let constraint =
            if type_params.iter().any(|p| p.is_const) && self.eat(&TokenKind::Where).is_some() {
                Some(self.parse_expr_no_struct())
            } else {
                None
            };
        self.expect(&TokenKind::LBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)?;

        let mut fields = Vec::new();
        while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
            let before = self.pos;
            let f_start = self.current_span();
            let f_pub = self.eat(&TokenKind::KwPub).is_some();
            let Some(f_name) = self.field_ident(ErrorCode::E0102_UNEXPECTED_TOKEN) else {
                while !matches!(
                    self.peek(),
                    TokenKind::Comma | TokenKind::RBrace | TokenKind::Eof
                ) {
                    self.bump();
                }
                let _ = self.eat(&TokenKind::Comma);
                if self.pos == before {
                    self.bump();
                }
                continue;
            };
            let _ = self.expect(&TokenKind::Colon, ErrorCode::E0102_UNEXPECTED_TOKEN);
            let ty = self.parse_spaced_type();
            self.reject_projection(&ty.base);
            let f_span = f_start.merge(ty.span);
            fields.push(StructField {
                id: self.ids.next_id(),
                is_pub: f_pub,
                name: f_name,
                ty,
                span: f_span,
            });
            if self.eat(&TokenKind::Comma).is_none() {
                if !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                    let span = self.current_span();
                    let got = self.peek().describe();
                    self.error(
                        ErrorCode::E0102_UNEXPECTED_TOKEN,
                        span,
                        format!("expected `,` or `}}` after struct field, found {got}"),
                    );
                }
                break;
            }
            if self.pos == before {
                break;
            }
        }

        let end = self
            .expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or_else(|| self.current_span(), |t| t.span);

        Some(StructDecl {
            constraint,
            id: self.ids.next_id(),
            is_pub,
            is_repr_c,
            is_scoped,
            alignment,
            is_linear,
            name,
            type_params,
            fields,
            span: start.merge(end),
        })
    }

    fn parse_enum_decl(
        &mut self,
        start: Span,
        is_pub: bool,
        repr_int: Option<IntPrim>,
        is_linear: bool,
    ) -> Option<EnumDecl> {
        self.expect(&TokenKind::KwEnum, ErrorCode::E0106_EXPECTED_ITEM)?;
        let name = self
            .expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "enum name")
            .unwrap_or_else(|| self.dummy_ident());
        let type_params = self.parse_type_params(true);

        self.expect(&TokenKind::LBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)?;

        let mut variants = Vec::new();
        while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
            let before = self.pos;
            let Some(v_name) =
                self.expect_ident(ErrorCode::E0102_UNEXPECTED_TOKEN, "enum variant name")
            else {
                while !matches!(
                    self.peek(),
                    TokenKind::Comma | TokenKind::RBrace | TokenKind::Eof
                ) {
                    self.bump();
                }
                let _ = self.eat(&TokenKind::Comma);
                if self.pos == before {
                    self.bump();
                }
                continue;
            };
            let v_start = v_name.span;
            let mut v_end = v_start;
            let mut fields = Vec::new();
            if self.eat(&TokenKind::LParen).is_some() {
                while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
                    let inner_before = self.pos;
                    let ty = self.parse_base_type();
                    self.reject_projection(&ty);
                    fields.push(ty);
                    if self.eat(&TokenKind::Comma).is_none() {
                        break;
                    }
                    if self.pos == inner_before {
                        break;
                    }
                }
                v_end = self
                    .expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN)
                    .map_or_else(|| self.current_span(), |t| t.span);
            }
            variants.push(EnumVariant {
                id: self.ids.next_id(),
                name: v_name,
                fields,
                span: v_start.merge(v_end),
            });
            if self.eat(&TokenKind::Comma).is_none() {
                if !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                    let span = self.current_span();
                    let got = self.peek().describe();
                    self.error(
                        ErrorCode::E0102_UNEXPECTED_TOKEN,
                        span,
                        format!("expected `,` or `}}` after enum variant, found {got}"),
                    );
                }
                break;
            }
            if self.pos == before {
                break;
            }
        }

        let end = self
            .expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or_else(|| self.current_span(), |t| t.span);

        Some(EnumDecl {
            id: self.ids.next_id(),
            is_pub,
            repr_int,
            is_linear,
            name,
            type_params,
            variants,
            span: start.merge(end),
        })
    }

    fn parse_type_alias(&mut self, start: Span, is_pub: bool) -> Option<TypeAlias> {
        self.expect(&TokenKind::KwType, ErrorCode::E0106_EXPECTED_ITEM)?;
        let name = self
            .expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "type alias name")
            .unwrap_or_else(|| self.dummy_ident());
        let type_params = self.parse_type_params(false);
        let _ = self.expect(&TokenKind::Eq, ErrorCode::E0102_UNEXPECTED_TOKEN);
        let target = self.parse_base_type();
        self.reject_projection(&target);
        let refinement = if let Some(token) = self.eat(&TokenKind::Where) {
            let errors = self.diags.error_count();
            let predicate = self.parse_expr();
            if self.diags.error_count() != errors || !matches!(self.peek(), TokenKind::Semi) {
                self.error(
                    ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                    token.span.merge(predicate.span),
                    "expected a pure integer or boolean predicate",
                );
            }
            Some(predicate)
        } else {
            None
        };
        let end = self
            .expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or(target.span, |t| t.span);

        Some(TypeAlias {
            id: self.ids.next_id(),
            is_pub,
            name,
            type_params,
            target,
            refinement,
            span: start.merge(end),
        })
    }

    fn parse_const_decl(&mut self, start: Span, is_pub: bool) -> Option<ConstDecl> {
        self.expect(&TokenKind::KwConst, ErrorCode::E0106_EXPECTED_ITEM)?;
        let name = self
            .expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "constant name")
            .unwrap_or_else(|| self.dummy_ident());
        let _ = self.expect(&TokenKind::Colon, ErrorCode::E0102_UNEXPECTED_TOKEN);
        let ty = self.parse_base_type();
        self.reject_projection(&ty);
        let _ = self.expect(&TokenKind::Eq, ErrorCode::E0102_UNEXPECTED_TOKEN);
        let value = self.parse_expr();
        let end = self
            .expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or(value.span, |t| t.span);

        Some(ConstDecl {
            id: self.ids.next_id(),
            is_pub,
            name,
            ty,
            value,
            span: start.merge(end),
        })
    }

    fn expect_abi_c(&mut self) {
        match self.peek() {
            TokenKind::StrLit(s) if s == "C" => {
                self.bump();
            }
            TokenKind::StrLit(other) => {
                let span = self.current_span();
                let found = other.clone();
                self.bump();
                self.error(
                    ErrorCode::E0102_UNEXPECTED_TOKEN,
                    span,
                    format!("unsupported ABI `\"{found}\"`; only `\"C\"` is supported in v0.1"),
                );
            }
            _ => {
                let span = self.current_span();
                let got = self.peek().describe();
                self.error(
                    ErrorCode::E0102_UNEXPECTED_TOKEN,
                    span,
                    format!("expected `\"C\"`, found {got}"),
                );
            }
        }
    }

    fn parse_extern_block(&mut self, start: Span) -> Option<ExternBlock> {
        self.expect(&TokenKind::KwExtern, ErrorCode::E0106_EXPECTED_ITEM)?;
        self.expect_abi_c();
        if self.peek() == &TokenKind::Kernel {
            self.error(
                ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                self.current_span(),
                "kernels cannot use the C ABI",
            );
            return None;
        }

        let bracketed = self.eat(&TokenKind::LBracket).is_some();
        let caps = if matches!(self.peek(), TokenKind::Ident(n) if n=="caps") {
            self.bump();
            self.parse_cap_clause()
        } else if bracketed {
            self.error(
                ErrorCode::E0509_INVALID_CAP_POLICY,
                self.current_span(),
                "expected caps(...)",
            );
            return None;
        } else if self.eat(&TokenKind::KwCap).is_some() {
            self.parse_cap_clause()
        } else {
            Vec::new()
        };

        if bracketed {
            self.expect(&TokenKind::RBracket, ErrorCode::E0509_INVALID_CAP_POLICY)?;
        }
        self.expect(&TokenKind::LBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)?;

        let mut fns = Vec::new();
        while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
            let before = self.pos;
            let fn_start = self.current_span();
            let is_pub = self.eat(&TokenKind::KwPub).is_some();
            if self
                .expect(&TokenKind::KwFn, ErrorCode::E0106_EXPECTED_ITEM)
                .is_none()
            {
                self.sync_stmt();
                if self.pos == before {
                    self.bump();
                }
                continue;
            }
            let name = self
                .expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "extern function name")
                .unwrap_or_else(|| self.dummy_ident());
            if self.peek() == &TokenKind::LBracket {
                self.error(
                    ErrorCode::E0806_GENERIC_FFI_FORBIDDEN,
                    self.current_span(),
                    "generic functions cannot use the C ABI",
                );
                let _ = self.parse_type_params(false);
            }
            let params = self.parse_param_list(false);
            let ret = self.parse_optional_ret_type();
            let return_refinement = (ret.is_some() && self.eat(&TokenKind::Where).is_some())
                .then(|| Box::new(self.parse_expr_no_struct()));
            let (requires, ensures, _) = self.parse_contracts(false);
            let fn_end = self
                .expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN)
                .map_or_else(|| self.current_span(), |t| t.span);

            fns.push(ExternFnDecl {
                return_refinement,
                requires,
                ensures,
                id: self.ids.next_id(),
                is_pub,
                name,
                params,
                ret,
                span: fn_start.merge(fn_end),
            });
            if self.pos == before {
                break;
            }
        }

        let end = self
            .expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or_else(|| self.current_span(), |t| t.span);

        Some(ExternBlock {
            id: self.ids.next_id(),
            caps,
            fns,
            span: start.merge(end),
        })
    }

    fn parse_cap_clause(&mut self) -> Vec<CapKind> {
        if self
            .expect(&TokenKind::LParen, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .is_none()
        {
            return Vec::new();
        }
        let mut caps = Vec::new();
        while let Some(cap) = self.parse_cap_kind() {
            caps.push(cap);
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        let _ = self.expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN);
        caps
    }

    fn parse_export_fn(&mut self, start: Span) -> Option<ExportFnDecl> {
        self.expect(&TokenKind::KwExport, ErrorCode::E0106_EXPECTED_ITEM)?;
        self.expect_abi_c();
        if self.peek() == &TokenKind::Kernel {
            self.error(
                ErrorCode::E0416_KERNEL_FORBIDDEN_OP,
                self.current_span(),
                "kernels cannot use the C ABI",
            );
            return None;
        }
        self.expect(&TokenKind::KwFn, ErrorCode::E0106_EXPECTED_ITEM)?;
        let name = self
            .expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "exported function name")
            .unwrap_or_else(|| self.dummy_ident());
        if self.peek() == &TokenKind::LBracket {
            self.error(
                ErrorCode::E0806_GENERIC_FFI_FORBIDDEN,
                self.current_span(),
                "generic functions cannot use the C ABI",
            );
            let _ = self.parse_type_params(false);
        }
        let params = self.parse_param_list(false);
        let ret = self.parse_optional_ret_type();
        let return_refinement = (ret.is_some() && self.eat(&TokenKind::Where).is_some())
            .then(|| Box::new(self.parse_expr_no_struct()));
        let (requires, ensures, decreases) = self.parse_contracts(true);
        let body = self.parse_block();
        let span = start.merge(body.span);

        Some(ExportFnDecl {
            decreases,
            return_refinement,
            requires,
            ensures,
            id: self.ids.next_id(),
            name,
            params,
            ret,
            body,
            span,
        })
    }

    fn parse_fn_decl(&mut self, start: Span, is_pub: bool, method: bool) -> Option<FnDecl> {
        let is_comptime = self.eat(&TokenKind::Comptime).is_some();
        let is_kernel = !is_comptime && self.eat(&TokenKind::Kernel).is_some();
        self.expect(&TokenKind::KwFn, ErrorCode::E0106_EXPECTED_ITEM)?;
        let name = self
            .expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "function name")
            .unwrap_or_else(|| self.dummy_ident());
        let type_params = self.parse_type_params(true);
        let params = self.parse_param_list(method);
        let ret = self.parse_optional_ret_type();
        let return_refinement = (ret.is_some() && self.eat(&TokenKind::Where).is_some())
            .then(|| Box::new(self.parse_expr_no_struct()));
        if return_refinement.is_some() && params.first().is_some_and(|p| p.name.name == "self") {
            self.error(
                ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                name.span,
                "use ensures result on receiver methods",
            );
        }
        let (requires, ensures, decreases) = self.parse_contracts(!is_kernel);
        let body = self.parse_block();
        let span = start.merge(body.span);

        Some(FnDecl {
            decreases,
            return_refinement,
            requires,
            ensures,
            is_comptime,
            is_kernel,
            id: self.ids.next_id(),
            is_pub,
            name,
            type_params,
            params,
            ret,
            body,
            span,
        })
    }

    fn parse_param_list(&mut self, method: bool) -> Vec<Param> {
        if self
            .expect(&TokenKind::LParen, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .is_none()
        {
            return Vec::new();
        }
        let mut params = Vec::new();
        while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
            let before = self.pos;
            let p_start = self.current_span();
            let mode = match self.peek() {
                TokenKind::KwLet => {
                    self.bump();
                    ParamMode::Let
                }
                TokenKind::KwInout => {
                    self.bump();
                    ParamMode::Inout
                }
                TokenKind::KwSink => {
                    self.bump();
                    ParamMode::Sink
                }
                TokenKind::KwCopy => {
                    self.bump();
                    ParamMode::Copy
                }
                _ => {
                    let span = self.current_span();
                    let got = self.peek().describe();
                    self.error(
                        ErrorCode::E0102_UNEXPECTED_TOKEN,
                        span,
                        format!("expected parameter mode (`let`, `inout`, `sink`, or `copy`), found {got}"),
                    );
                    while !matches!(
                        self.peek(),
                        TokenKind::Comma | TokenKind::RParen | TokenKind::Eof
                    ) {
                        self.bump();
                    }
                    let _ = self.eat(&TokenKind::Comma);
                    if self.pos == before {
                        self.bump();
                    }
                    continue;
                }
            };
            let name = if self.standard_module
                && mode == ParamMode::Let
                && matches!(self.peek(), TokenKind::Underscore)
            {
                Ident {
                    name: "_".into(),
                    span: self.bump().span,
                }
            } else {
                self.expect_ident(ErrorCode::E0102_UNEXPECTED_TOKEN, "parameter name")
                    .unwrap_or_else(|| self.dummy_ident())
            };
            let ty = if name.name == "self" && method && params.is_empty() {
                let span = name.span;
                SpacedType {
                    space: None,
                    span,
                    base: BaseType {
                        span,
                        kind: BaseTypeKind::Named {
                            name: Ident {
                                name: "Self".into(),
                                span,
                            },
                            args: vec![],
                        },
                    },
                }
            } else {
                if name.name == "self" {
                    self.error(
                        ErrorCode::E0102_UNEXPECTED_TOKEN,
                        name.span,
                        "self must be the first method parameter",
                    );
                }
                self.expect(&TokenKind::Colon, ErrorCode::E0102_UNEXPECTED_TOKEN);
                self.parse_spaced_type()
            };
            if name.name == "_"
                && !matches!(
                    ty.base.kind,
                    BaseTypeKind::Cap(silex_ast::CapKind::Declassify)
                )
            {
                self.error(
                    ErrorCode::E0102_UNEXPECTED_TOKEN,
                    name.span,
                    "expected a named parameter",
                );
            }
            let span = p_start.merge(ty.span);
            params.push(Param {
                id: self.ids.next_id(),
                mode,
                name,
                ty,
                span,
            });
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
            if self.pos == before {
                break;
            }
        }
        let _ = self.expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN);
        params
    }

    fn parse_contracts(&mut self, concrete: bool) -> (Vec<Expr>, Vec<Expr>, Option<Box<Expr>>) {
        let mut decreases = None;
        let (mut requires, mut ensures) = (vec![], vec![]);
        loop {
            if matches!(self.peek(),TokenKind::Ident(s) if s=="decreases") {
                if !concrete {
                    self.error(
                        ErrorCode::E0708_UNSUPPORTED_RECURSION_DESCENT,
                        self.current_span(),
                        "decreases requires a concrete non-kernel function",
                    );
                } else if decreases.is_some() {
                    self.error(
                        ErrorCode::E0102_UNEXPECTED_TOKEN,
                        self.current_span(),
                        "duplicate decreases clause",
                    );
                }
                self.bump();
                decreases = self.parse_decreases_measure();
                continue;
            }
            let post = matches!(self.peek(), TokenKind::Ident(s) if s == "ensures");
            let clauses = match self.peek() {
                TokenKind::Ident(s) if s == "requires" => &mut requires,
                TokenKind::Ident(s) if s == "ensures" => &mut ensures,
                _ => break,
            };
            self.bump();
            self.contract_post = Some(post);
            clauses.push(self.parse_expr_no_struct());
            self.contract_post = None;
        }
        (requires, ensures, decreases)
    }

    fn parse_optional_ret_type(&mut self) -> Option<SpacedType> {
        if self.eat(&TokenKind::Arrow).is_some() {
            if let Some(token) = self.eat(&TokenKind::Bang) {
                let span = token.span;
                return Some(SpacedType {
                    base: BaseType {
                        kind: BaseTypeKind::Never,
                        span,
                    },
                    space: None,
                    span,
                });
            }
            Some(self.parse_spaced_type())
        } else {
            None
        }
    }

    // ------------------------------------------------------------------
    // Types & memory spaces
    // ------------------------------------------------------------------

    fn parse_spaced_type(&mut self) -> SpacedType {
        self.spaced_type(false)
    }
    fn spaced_type(&mut self, variable: bool) -> SpacedType {
        let mut space = None;
        let base = self.parse_base_type_inner(Some(&mut space));
        let mut span = base.span;

        if self.eat(&TokenKind::At).is_some() {
            let (parsed_space, sp_span) = self.parse_memory_space(space.is_some());
            space = parsed_space;
            span = span.merge(sp_span);

            // Reject duplicate `@space` annotations like `u8@host@enclave`.
            while self.eat(&TokenKind::At).is_some() {
                let (_, dup_span) = self.parse_memory_space(true);
                span = span.merge(dup_span);
            }
        }

        if space.is_some() && matches!(self.peek(), TokenKind::ColonColon) {
            self.error(
                ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION,
                span,
                "cannot project from a space-annotated type",
            );
        }
        if space.is_some() && matches!(base.kind, BaseTypeKind::AssocProj { .. }) {
            self.error(
                ErrorCode::E0406_SPACE_ON_TYPE_PARAM,
                span,
                "projections must be unspaced",
            );
        }
        if space == Some(MemorySpace::GpuShared) && !variable {
            self.error(
                ErrorCode::E0401_SPACE_MISMATCH,
                span,
                "shared storage requires a kernel variable",
            );
        }
        SpacedType { base, space, span }
    }

    fn parse_base_type(&mut self) -> BaseType {
        let mut base = self.parse_base_type_inner(None);
        while self.eat(&TokenKind::At).is_some() {
            if matches!(base.kind, BaseTypeKind::AssocProj { .. }) {
                self.error(
                    ErrorCode::E0406_SPACE_ON_TYPE_PARAM,
                    base.span,
                    "projections must be unspaced",
                );
            }
            let (_, sp_span) = self.parse_memory_space(true);
            base.span = base.span.merge(sp_span);
        }
        base
    }

    fn parse_memory_space(&mut self, is_nested: bool) -> (Option<MemorySpace>, Span) {
        let span = self.current_span();
        if let TokenKind::Ident(s) = self.peek() {
            let name = s.clone();
            self.bump();
            if is_nested {
                self.error(
                    ErrorCode::E0110_NESTED_MEMORY_SPACE,
                    span,
                    format!(
                        "`@{name}` is only allowed on the outermost type of a parameter, struct field, local, or return type"
                    ),
                );
                return (None, span);
            }
            match name.as_str() {
                "gpu_shared" => (Some(MemorySpace::GpuShared), span),
                "gpu" => (Some(MemorySpace::Gpu), span),
                "host" => (Some(MemorySpace::Host), span),
                "enclave" => (Some(MemorySpace::Enclave), span),
                "dma_shared" => (Some(MemorySpace::DmaShared), span),
                _ => {
                    self.error(
                        ErrorCode::E0108_EXPECTED_TYPE,
                        span,
                        format!(
                            "unknown memory space `@{name}`; expected `@host`, `@enclave`, `@dma_shared`, or `@gpu`"
                        ),
                    );
                    (None, span)
                }
            }
        } else {
            let got = self.peek().describe();
            let code = if is_nested {
                ErrorCode::E0110_NESTED_MEMORY_SPACE
            } else {
                ErrorCode::E0108_EXPECTED_TYPE
            };
            self.error(
                code,
                span,
                format!("expected memory space name, found {got}"),
            );
            (None, span)
        }
    }

    fn parse_base_type_inner(&mut self, outer: Option<&mut Option<MemorySpace>>) -> BaseType {
        if self.depth > crate::MAX_PARSE_DEPTH {
            self.limit();
            return BaseType {
                kind: BaseTypeKind::Unit,
                span: self.current_span(),
            };
        }
        self.depth += 1;
        let result = self.base_type_contents(outer);
        self.depth -= 1;
        result
    }
    fn base_type_contents(&mut self, mut outer: Option<&mut Option<MemorySpace>>) -> BaseType {
        let start = self.current_span();

        if let TokenKind::IntLit { value, suffix } = self.peek().clone() {
            self.bump();
            if value > u128::from(u64::MAX) || !matches!(suffix, None | Some(IntPrim::Usize)) {
                self.error(
                    ErrorCode::E0105_INVALID_INT_LITERAL,
                    start,
                    "constant type arguments require a usize value",
                );
            }
            return BaseType {
                kind: BaseTypeKind::ConstValue(u64::try_from(value).unwrap_or_default()),
                span: start,
            };
        }
        match self.peek() {
            TokenKind::KwDyn => {
                self.bump();
                let tr = self
                    .expect_ident(ErrorCode::E0236_INVALID_DYN_TRAIT, "trait name")
                    .unwrap_or_else(|| self.dummy_ident());
                let mut args = vec![];
                let mut offset = 0;
                let mut end = start;
                for group in 0..2 {
                    if self.eat(&TokenKind::LBracket).is_none() {
                        break;
                    }
                    offset = args.len();
                    while !matches!(self.peek(), TokenKind::RBracket | TokenKind::Eof) {
                        if args.len() - offset == 64 {
                            self.error(
                                ErrorCode::E0236_INVALID_DYN_TRAIT,
                                start,
                                "too many dispatch types",
                            );
                            break;
                        }
                        args.push(self.parse_base_type());
                        if self.eat(&TokenKind::Comma).is_none() {
                            break;
                        }
                    }
                    end = self
                        .expect(&TokenKind::RBracket, ErrorCode::E0236_INVALID_DYN_TRAIT)
                        .map_or(start, |t| t.span);
                    if args.len() == offset {
                        self.error(
                            ErrorCode::E0236_INVALID_DYN_TRAIT,
                            start,
                            "empty dispatch type list",
                        );
                    }
                    if group == 1 {
                        break;
                    }
                }
                let n = args.len() - offset;
                if n == 0 {
                    self.error(
                        ErrorCode::E0236_INVALID_DYN_TRAIT,
                        start,
                        "expected concrete dispatch members",
                    );
                }
                let key = format!("$dyn${}${offset}${n}", tr.name);
                self.dispatch.insert(key.clone(), (offset, n, start));
                BaseType {
                    span: start.merge(end),
                    kind: BaseTypeKind::Named {
                        name: Ident {
                            name: key,
                            span: start,
                        },
                        args,
                    },
                }
            }
            TokenKind::LParen => {
                self.bump();
                let mut args = vec![];
                while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
                    args.push(self.parse_base_type());
                    if self.eat(&TokenKind::Comma).is_none() {
                        break;
                    }
                }
                let end = self
                    .expect(&TokenKind::RParen, ErrorCode::E0108_EXPECTED_TYPE)
                    .map_or(start, |t| t.span);
                let kind = if args.is_empty() {
                    BaseTypeKind::Unit
                } else {
                    self.tuples.insert(args.len(), start);
                    BaseTypeKind::Named {
                        name: Ident {
                            name: format!("$tuple{}", args.len()),
                            span: start,
                        },
                        args,
                    }
                };
                BaseType {
                    kind,
                    span: start.merge(end),
                }
            }
            TokenKind::LBracket => {
                self.bump();
                let elem = self.parse_base_type();
                let _ = self.expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN);
                let len = self.parse_fixed_len();
                let end = self
                    .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
                    .map_or_else(|| self.current_span(), |t| t.span);
                BaseType {
                    kind: BaseTypeKind::Array {
                        elem: Box::new(elem),
                        len,
                    },
                    span: start.merge(end),
                }
            }
            TokenKind::KwSlice => {
                self.bump();
                let _ = self.expect(&TokenKind::LBracket, ErrorCode::E0108_EXPECTED_TYPE);
                let inner = self.parse_base_type();
                let end = self
                    .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
                    .map_or(inner.span, |t| t.span);
                BaseType {
                    kind: BaseTypeKind::Slice(Box::new(inner)),
                    span: start.merge(end),
                }
            }
            TokenKind::KwMutSlice => {
                self.bump();
                let _ = self.expect(&TokenKind::LBracket, ErrorCode::E0108_EXPECTED_TYPE);
                let inner = self.parse_base_type();
                let end = self
                    .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
                    .map_or(inner.span, |t| t.span);
                BaseType {
                    kind: BaseTypeKind::MutSlice(Box::new(inner)),
                    span: start.merge(end),
                }
            }
            TokenKind::KwCap => {
                self.bump();
                let cap_span = self.current_span();
                let cap = self.parse_cap_kind().unwrap_or(CapKind::Unsafe);
                BaseType {
                    kind: BaseTypeKind::Cap(cap),
                    span: start.merge(cap_span),
                }
            }
            TokenKind::KwRootCap => {
                let tok = self.bump();
                BaseType {
                    kind: BaseTypeKind::RootCap,
                    span: tok.span,
                }
            }
            TokenKind::Ident(name) => {
                if name == "Cap" {
                    self.bump();
                    self.expect(&TokenKind::LBracket, ErrorCode::E0108_EXPECTED_TYPE);
                    let cap = self.parse_cap_kind().unwrap_or(CapKind::Unsafe);
                    let end = self
                        .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or(start, |t| t.span);
                    BaseType {
                        kind: BaseTypeKind::Cap(cap),
                        span: start.merge(end),
                    }
                } else if name == "Arena" {
                    self.bump();
                    self.expect(&TokenKind::LBracket, ErrorCode::E0108_EXPECTED_TYPE);
                    let capacity = if matches!(self.peek(), TokenKind::Ident(_)) {
                        self.error(
                            ErrorCode::E0214_INVALID_CONST,
                            start,
                            "Arena requires a literal capacity",
                        );
                        self.parse_fixed_len();
                        0
                    } else {
                        self.parse_array_len()
                    };
                    let end = self
                        .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or(start, |t| t.span);
                    BaseType {
                        kind: BaseTypeKind::Arena { capacity },
                        span: start.merge(end),
                    }
                } else if let Some(prim) = parse_prim_type(name) {
                    let tok = self.bump();
                    BaseType {
                        kind: BaseTypeKind::Prim(prim),
                        span: tok.span,
                    }
                } else {
                    let tok = self.bump();
                    let ident = if let TokenKind::Ident(n) = tok.kind {
                        Ident {
                            name: n,
                            span: tok.span,
                        }
                    } else {
                        unreachable!()
                    };
                    if self.eat(&TokenKind::ColonColon).is_some() {
                        let member = self
                            .expect_ident(ErrorCode::E0108_EXPECTED_TYPE, "associated type")
                            .unwrap_or_else(|| self.dummy_ident());
                        let mut tail = Vec::new();
                        while self.eat(&TokenKind::ColonColon).is_some() {
                            let Some(next) = self.expect_ident(
                                ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION,
                                "associated type",
                            ) else {
                                break;
                            };
                            if tail.len() >= 15 {
                                self.error(
                                    ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
                                    next.span,
                                    "at most 16 associated type projections",
                                );
                                break;
                            }
                            tail.push(next);
                        }
                        return BaseType {
                            span: start.merge(tail.last().unwrap_or(&member).span),
                            kind: BaseTypeKind::AssocProj {
                                base: ident,
                                member,
                                tail,
                            },
                        };
                    }
                    if matches!(ident.name.as_str(), "Stdin" | "Stdout") {
                        let kind = if ident.name == "Stdin" {
                            silex_ast::ProcHandle::Stdin
                        } else {
                            silex_ast::ProcHandle::Stdout
                        };
                        return BaseType {
                            kind: BaseTypeKind::ProcHandle(kind, CapKind::Stdio),
                            span: ident.span,
                        };
                    }
                    let proc_handle = match ident.name.as_str() {
                        "ProcessHandle" => Some(ProcessHandle),
                        "PipeRead" => Some(PipeRead),
                        "PipeWrite" => Some(PipeWrite),
                        "PipePair" => Some(PipePair),
                        _ => None,
                    };
                    if let Some(handle) = proc_handle {
                        let code = ErrorCode::E0509_INVALID_CAP_POLICY;
                        self.expect(&TokenKind::LBracket, code);
                        let policy = self
                            .policy_tokens()
                            .filter(|k| matches!(k, CapKind::ProcExec(_)))
                            .unwrap_or_else(|| {
                                self.error(code, start, "expected Proc[Exec(path)]");
                                CapKind::ProcExec(String::new())
                            });
                        self.expect(&TokenKind::RBracket, code);
                        return BaseType {
                            kind: BaseTypeKind::ProcHandle(handle, policy),
                            span: start.merge(self.tokens[self.pos - 1].span),
                        };
                    }
                    let handle = match ident.name.as_str() {
                        "TcpStream" => Some(silex_ast::NetHandle::TcpStream),
                        "TcpListener" => Some(silex_ast::NetHandle::TcpListener),
                        "UdpSocket" => Some(silex_ast::NetHandle::UdpSocket),
                        "Reactor" => Some(silex_ast::NetHandle::Reactor),
                        _ => None,
                    };
                    if let Some(handle) = handle {
                        let code = ErrorCode::E0511_NET_CAP_MISMATCH;
                        self.expect(&TokenKind::LBracket, code);
                        let policy = self.policy_tokens().unwrap_or_else(|| {
                            self.error(code, start, "expected a network policy");
                            CapKind::Net
                        });
                        self.expect(&TokenKind::RBracket, code);
                        return BaseType {
                            kind: BaseTypeKind::NetHandle(handle, policy),
                            span: start.merge(self.tokens[self.pos - 1].span),
                        };
                    }
                    if ident.name == "MmapRo" {
                        let Some(policy) = self.policy_args("MmapRo") else {
                            self.error(
                                ErrorCode::E0509_INVALID_CAP_POLICY,
                                start,
                                "expected MmapRo[Root(path)]",
                            );
                            return BaseType {
                                kind: BaseTypeKind::Unit,
                                span: start,
                            };
                        };
                        return BaseType {
                            kind: BaseTypeKind::MmapRo(policy),
                            span: start.merge(self.tokens[self.pos - 1].span),
                        };
                    }
                    if ident.name == "FileHandle" {
                        let Some(policy @ CapKind::Fs { .. }) = self.policy_args("Fs") else {
                            self.error(
                                ErrorCode::E0509_INVALID_CAP_POLICY,
                                start,
                                "expected FileHandle[Mode, Root(path)]",
                            );
                            return BaseType {
                                kind: BaseTypeKind::Unit,
                                span: start,
                            };
                        };
                        return BaseType {
                            kind: BaseTypeKind::FileHandle(policy),
                            span: start.merge(self.tokens[self.pos - 1].span),
                        };
                    }
                    if ident.name == "WasiFd" {
                        if self.eat(&TokenKind::LBracket).is_some() {
                            let code = ErrorCode::E0509_INVALID_CAP_POLICY;
                            self.expect(&TokenKind::Ident("Root".into()), code);
                            self.expect(&TokenKind::LParen, code);
                            let root = if let TokenKind::StrLit(value) = self.peek().clone() {
                                self.bump();
                                value
                            } else {
                                String::new()
                            };
                            if !silex_ast::valid_fs_root(&root) {
                                self.error(code, start, "invalid WASI descriptor root");
                            }
                            self.expect(&TokenKind::RParen, code);
                            let end = self
                                .expect(&TokenKind::RBracket, code)
                                .map_or(start, |t| t.span);
                            return BaseType {
                                kind: BaseTypeKind::WasiFd(root),
                                span: start.merge(end),
                            };
                        }
                        return BaseType {
                            kind: BaseTypeKind::WasiFd("/".into()),
                            span: ident.span,
                        };
                    }
                    let mut end = ident.span;
                    let mut args = Vec::new();
                    if self.eat(&TokenKind::LBracket).is_some() {
                        loop {
                            let before = self.pos;
                            // A view and its discriminant share one space.
                            if args.is_empty()
                                && matches!(ident.name.as_str(), "Result" | "Option")
                                && matches!(self.peek(), TokenKind::KwSlice | TokenKind::KwMutSlice)
                                && let Some(space) = outer.take()
                            {
                                let view = self.parse_spaced_type();
                                *space = view.space;
                                args.push(view.base);
                            } else {
                                args.push(self.parse_base_type());
                            }
                            if matches!(self.peek(), TokenKind::Eq) {
                                self.error(
                                    ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION,
                                    self.current_span(),
                                    "associated type equalities require a trait bound",
                                );
                                self.bump();
                                self.parse_base_type();
                            }
                            if self.eat(&TokenKind::Comma).is_none() {
                                break;
                            }
                            if self.pos == before {
                                break;
                            }
                        }
                        end = self
                            .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
                            .map_or_else(|| self.current_span(), |t| t.span);
                    }
                    BaseType {
                        kind: BaseTypeKind::Named { name: ident, args },
                        span: start.merge(end),
                    }
                }
            }
            _ => {
                let span = self.current_span();
                let got = self.peek().describe();
                self.error(
                    ErrorCode::E0108_EXPECTED_TYPE,
                    span,
                    format!("expected type, found {got}"),
                );
                BaseType {
                    kind: BaseTypeKind::Unit,
                    span,
                }
            }
        }
    }

    fn parse_cap_kind(&mut self) -> Option<CapKind> {
        let span = self.current_span();
        let result = self.policy_tokens();
        if result.is_none() {
            self.error(
                ErrorCode::E0509_INVALID_CAP_POLICY,
                span,
                "invalid capability policy",
            );
        }
        result
    }

    fn policy_tokens(&mut self) -> Option<CapKind> {
        let TokenKind::Ident(name) = self.peek().clone() else {
            return None;
        };
        self.bump();
        // MmapRo is a handle spelling, never a capability name.
        if name == "MmapRo" {
            return None;
        }
        self.policy_args(&name)
    }
    fn policy_args(&mut self, name: &str) -> Option<CapKind> {
        use TokenKind::{Comma, Ident, LBracket, LParen, RBracket, RParen, StrLit};
        use silex_ast::FsMode;
        if self.eat(&LBracket).is_none() {
            return CapKind::parse(name);
        }
        let direct_alias = name == "MmapRo" && matches!(self.peek(), TokenKind::At);
        let first = if direct_alias {
            "Root".to_owned()
        } else {
            let Ident(first) = self.peek().clone() else {
                return None;
            };
            self.bump();
            first
        };
        let mode = match (name, first.as_str()) {
            ("MmapRo", "Root") => Some(FsMode::ReadOnly),
            ("Gpu", "Confidential") => {
                self.eat(&RBracket)?;
                return Some(CapKind::GpuConfidential);
            }
            ("Proc", "Exec") | ("Net", "AllowHost" | "Listen") => None,
            ("Fs", "ReadOnly" | "ReadWrite") => {
                self.eat(&Comma)?;
                if !matches!(self.peek(), TokenKind::At) {
                    self.eat(&Ident("Root".into()))?;
                }
                Some(if first == "ReadOnly" {
                    FsMode::ReadOnly
                } else {
                    FsMode::ReadWrite
                })
            }
            _ => return None,
        };
        let direct = direct_alias || name == "Fs" && matches!(self.peek(), TokenKind::At);
        if !direct {
            self.eat(&LParen)?;
        }
        let value = if self.eat(&TokenKind::At).is_some() {
            let Ident(key) = self.peek().clone() else {
                return None;
            };
            let site = self.bump().span;
            if !direct {
                self.eat(&RParen)?;
            }
            self.eat(&RBracket)?;
            let Some(settings) = &self.settings else {
                // Syntax-only parsing for fmt retains the symbolic argument.
                let alias = format!("@{key}");
                return Some(match mode {
                    Some(mode) => CapKind::Fs { mode, root: alias },
                    None if first == "Listen" => CapKind::NetListen(alias),
                    None if first == "AllowHost" => CapKind::NetAllowHost(alias),
                    _ => return None,
                });
            };
            let Some(value) = settings.aliases.get(&key) else {
                self.error(
                    ErrorCode::E0506_INVALID_MANIFEST,
                    site,
                    "unknown or unforwarded policy alias",
                );
                return None;
            };
            value.clone()
        } else {
            let StrLit(value) = self.peek().clone() else {
                return None;
            };
            self.bump();
            self.eat(&RParen)?;
            self.eat(&RBracket)?;
            value
        };
        match mode {
            Some(mode) => CapKind::fs(mode, value),
            None if first == "Exec" => {
                silex_ast::valid_exec_path(&value).then_some(CapKind::ProcExec(value))
            }
            None if first == "Listen" => {
                let policy = CapKind::NetListen(value);
                if policy.native_net().is_none() {
                    self.error(
                        ErrorCode::E0511_NET_CAP_MISMATCH,
                        self.tokens[self.pos - 3].span,
                        "Listen requires a canonical IPv4 address and port",
                    );
                }
                Some(policy)
            }
            None => CapKind::net_allow_host(value),
        }
    }

    fn parse_fixed_len(&mut self) -> silex_ast::ArrayLen {
        if matches!(self.peek(), TokenKind::Ident(_)) {
            let id = self
                .expect_ident(ErrorCode::E0105_INVALID_INT_LITERAL, "array length")
                .unwrap();
            if self.eat(&TokenKind::ColonColon).is_some()
                && let Some(member) =
                    self.expect_ident(ErrorCode::E0106_EXPECTED_ITEM, "associated constant")
            {
                return silex_ast::ArrayLen::Associated { base: id, member };
            }
            silex_ast::ArrayLen::Named(id)
        } else {
            silex_ast::ArrayLen::Literal(self.parse_array_len())
        }
    }
    fn parse_array_len(&mut self) -> u64 {
        let span = self.current_span();
        if let TokenKind::IntLit { value, suffix } = self.peek() {
            let v = *value;
            let suf = *suffix;
            self.bump();
            if let Some(p) = suf
                && p != IntPrim::Usize
            {
                self.error(
                    ErrorCode::E0105_INVALID_INT_LITERAL,
                    span,
                    format!(
                        "array length cannot have suffix `{}`; expected unsuffixed integer or `usize`",
                        p.as_str()
                    ),
                );
            }
            if let Ok(len) = u64::try_from(v) {
                len
            } else {
                self.error(
                    ErrorCode::E0105_INVALID_INT_LITERAL,
                    span,
                    "array length overflows `u64`",
                );
                0
            }
        } else {
            let got = self.peek().describe();
            self.error(
                ErrorCode::E0105_INVALID_INT_LITERAL,
                span,
                format!("expected integer literal for array length, found {got}"),
            );
            0
        }
    }

    // ------------------------------------------------------------------
    // Blocks & statements
    // ------------------------------------------------------------------

    fn parse_block(&mut self) -> Block {
        let start = self.current_span();
        if self
            .expect(&TokenKind::LBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .is_none()
        {
            return Block {
                id: self.ids.next_id(),
                stmts: Vec::new(),
                tail: None,
                span: start,
            };
        }

        let mut stmts = Vec::new();
        let mut tail = None;

        while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
            let before = self.pos;
            match self.peek() {
                TokenKind::KwLet => {
                    if matches!(self.peek_at(1), TokenKind::Ident(n) if n=="mut")
                        && matches!(self.peek_at(2), TokenKind::Ident(_))
                    {
                        self.bump();
                        stmts.push(self.parse_var_stmt());
                    } else {
                        stmts.push(self.parse_let_stmt());
                    }
                }
                TokenKind::KwVar => {
                    stmts.push(self.parse_var_stmt());
                }
                TokenKind::KwReturn => {
                    stmts.push(self.parse_return_stmt());
                }
                TokenKind::KwBreak => {
                    stmts.push(self.parse_break_stmt());
                }
                TokenKind::KwContinue => {
                    stmts.push(self.parse_continue_stmt());
                }
                _ if self.is_block_like_start() => {
                    let expr = self.descend(Self::parse_block_like_expr);
                    if matches!(self.peek(), TokenKind::RBrace) {
                        tail = Some(Box::new(expr));
                        break;
                    }
                    if self.can_continue_expr() {
                        let expr = self.parse_postfix_tail(expr);
                        let expr = self.parse_pratt_from(expr, 0, true);
                        if self.eat(&TokenKind::Eq).is_some() {
                            let value = self.parse_expr();
                            let end = self
                                .expect(&TokenKind::Semi, ErrorCode::E0102_UNEXPECTED_TOKEN)
                                .map_or(value.span, |t| t.span);
                            let span = expr.span.merge(end);
                            stmts.push(Stmt {
                                id: self.ids.next_id(),
                                kind: StmtKind::Assign {
                                    target: expr,
                                    value,
                                },
                                span,
                            });
                        } else if matches!(self.peek(), TokenKind::RBrace) {
                            tail = Some(Box::new(expr));
                            break;
                        } else {
                            let end = self.finish_stmt_semi(expr.span);
                            let span = expr.span.merge(end);
                            stmts.push(Stmt {
                                id: self.ids.next_id(),
                                kind: StmtKind::Expr(expr),
                                span,
                            });
                        }
                    } else if let Some(semi) = self.eat(&TokenKind::Semi) {
                        let span = expr.span.merge(semi.span);
                        stmts.push(Stmt {
                            id: self.ids.next_id(),
                            kind: StmtKind::Expr(expr),
                            span,
                        });
                    } else {
                        // Standalone block-like statement: no semicolon required.
                        let span = expr.span;
                        stmts.push(Stmt {
                            id: self.ids.next_id(),
                            kind: StmtKind::Expr(expr),
                            span,
                        });
                    }
                }
                _ => {
                    let expr = self.parse_expr();
                    if self.eat(&TokenKind::Eq).is_some() {
                        let value = self.parse_expr();
                        let end = self.finish_stmt_semi(value.span);
                        let span = expr.span.merge(end);
                        stmts.push(Stmt {
                            id: self.ids.next_id(),
                            kind: StmtKind::Assign {
                                target: expr,
                                value,
                            },
                            span,
                        });
                    } else if matches!(self.peek(), TokenKind::RBrace) {
                        tail = Some(Box::new(expr));
                        break;
                    } else if let Some(semi) = self.eat(&TokenKind::Semi) {
                        let span = expr.span.merge(semi.span);
                        stmts.push(Stmt {
                            id: self.ids.next_id(),
                            kind: StmtKind::Expr(expr),
                            span,
                        });
                    } else {
                        let span = self.current_span();
                        let got = self.peek().describe();
                        self.error(
                            ErrorCode::E0102_UNEXPECTED_TOKEN,
                            span,
                            format!("expected `;` or `=` after expression, found {got}"),
                        );
                        let expr_span = expr.span;
                        stmts.push(Stmt {
                            id: self.ids.next_id(),
                            kind: StmtKind::Expr(expr),
                            span: expr_span,
                        });
                        self.sync_stmt();
                    }
                }
            }

            if self.pos == before && !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                self.bump();
            }
        }

        let end = self
            .expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or_else(|| self.current_span(), |t| t.span);

        Block {
            id: self.ids.next_id(),
            stmts,
            tail,
            span: start.merge(end),
        }
    }

    fn finish_stmt_semi(&mut self, fallback_end: Span) -> Span {
        if let Some(semi) = self.eat(&TokenKind::Semi) {
            semi.span
        } else {
            let span = self.current_span();
            let got = self.peek().describe();
            self.error(
                ErrorCode::E0102_UNEXPECTED_TOKEN,
                span,
                format!("expected `;`, found {got}"),
            );
            self.sync_stmt();
            fallback_end
        }
    }

    fn parse_let_stmt(&mut self) -> Stmt {
        let start = self.bump().span; // consume `let`
        let pattern = self.parse_pattern();
        let ty = if self.eat(&TokenKind::Colon).is_some() {
            Some(self.parse_spaced_type())
        } else {
            None
        };
        let _ = self.expect(&TokenKind::Eq, ErrorCode::E0102_UNEXPECTED_TOKEN);
        let init = self.parse_expr();
        let end = self.finish_stmt_semi(init.span);

        Stmt {
            id: self.ids.next_id(),
            kind: StmtKind::Let { pattern, ty, init },
            span: start.merge(end),
        }
    }

    fn parse_var_stmt(&mut self) -> Stmt {
        let start = self.bump().span; // consume `var`
        let name = self
            .expect_ident(ErrorCode::E0111_EXPECTED_PATTERN, "variable name")
            .unwrap_or_else(|| self.dummy_ident());
        let ty = if self.eat(&TokenKind::Colon).is_some() {
            Some(self.spaced_type(true))
        } else {
            None
        };
        let init = if ty
            .as_ref()
            .is_some_and(|a| a.space == Some(MemorySpace::GpuShared))
        {
            if self.peek() != &TokenKind::Semi {
                self.error(
                    ErrorCode::E0401_SPACE_MISMATCH,
                    start,
                    "shared variables have no initializer",
                );
            }
            Expr {
                id: self.ids.next_id(),
                kind: ExprKind::Unit,
                span: start,
            }
        } else {
            let _ = self.expect(&TokenKind::Eq, ErrorCode::E0102_UNEXPECTED_TOKEN);
            self.parse_expr()
        };
        let end = self.finish_stmt_semi(init.span);
        Stmt {
            id: self.ids.next_id(),
            kind: StmtKind::Var { name, ty, init },
            span: start.merge(end),
        }
    }

    fn parse_return_stmt(&mut self) -> Stmt {
        let start = self.bump().span; // consume `return`
        let value = if matches!(self.peek(), TokenKind::Semi) {
            None
        } else {
            Some(self.parse_expr())
        };
        let fallback = value.as_ref().map_or(start, |e| e.span);
        let end = self.finish_stmt_semi(fallback);

        Stmt {
            id: self.ids.next_id(),
            kind: StmtKind::Return(value),
            span: start.merge(end),
        }
    }

    fn parse_break_stmt(&mut self) -> Stmt {
        let start = self.bump().span; // consume `break`
        let end = self.finish_stmt_semi(start);
        Stmt {
            id: self.ids.next_id(),
            kind: StmtKind::Break,
            span: start.merge(end),
        }
    }

    fn parse_continue_stmt(&mut self) -> Stmt {
        let start = self.bump().span; // consume `continue`
        let end = self.finish_stmt_semi(start);
        Stmt {
            id: self.ids.next_id(),
            kind: StmtKind::Continue,
            span: start.merge(end),
        }
    }

    // ------------------------------------------------------------------
    // Expressions (Pratt parser)
    // ------------------------------------------------------------------

    fn is_block_like_start(&self) -> bool {
        matches!(
            self.peek(),
            TokenKind::KwIf
                | TokenKind::KwMatch
                | TokenKind::KwWhile
                | TokenKind::KwLoop
                | TokenKind::KwFor
                | TokenKind::LBrace
        )
    }

    fn can_continue_expr(&self) -> bool {
        matches!(
            self.peek(),
            TokenKind::Dot
                | TokenKind::LBracket
                | TokenKind::Question
                | TokenKind::KwAs
                | TokenKind::Eq
        ) || infix_bp(self.peek()).is_some()
    }

    fn is_postfix_start(&self) -> bool {
        matches!(
            self.peek(),
            TokenKind::LParen
                | TokenKind::Dot
                | TokenKind::LBracket
                | TokenKind::Question
                | TokenKind::KwAs
        )
    }

    fn parse_expr(&mut self) -> Expr {
        self.descend(|p| p.parse_expr_bp(0, true))
    }

    fn parse_expr_no_struct(&mut self) -> Expr {
        self.descend(|p| p.parse_expr_bp(0, false))
    }

    fn parse_expr_bp(&mut self, min_bp: u8, allow_struct: bool) -> Expr {
        let lhs = self.parse_unary(allow_struct);
        self.parse_pratt_from(lhs, min_bp, allow_struct)
    }

    fn parse_pratt_from(&mut self, mut lhs: Expr, min_bp: u8, allow_struct: bool) -> Expr {
        let mut has_cmp = false;

        while let Some((op, l_bp, r_bp)) = infix_bp(self.peek()) {
            if l_bp < min_bp {
                break;
            }

            let op_span = self.current_span();
            let is_cmp = is_comparison(op);
            if is_cmp && has_cmp {
                self.error(
                    ErrorCode::E0102_UNEXPECTED_TOKEN,
                    op_span,
                    "comparison operators are non-associative and cannot be chained; use parentheses or `&&`",
                );
            }
            if is_cmp {
                has_cmp = true;
            }

            self.bump();
            let rhs = self.descend(|p| p.parse_expr_bp(r_bp, allow_struct));
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                id: self.ids.next_id(),
                kind: ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            };
            if !lhs.bounded() {
                self.limit();
                break;
            }
        }

        lhs
    }

    fn parse_unary(&mut self, allow_struct: bool) -> Expr {
        match self.peek() {
            TokenKind::KwSink => {
                let start = self.bump().span;
                let place = self.parse_place_expr(false);
                let span = start.merge(place.span);
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Sink(Box::new(place)),
                    span,
                }
            }
            TokenKind::Bang | TokenKind::Tilde => {
                let start = self.bump().span;
                let operand = self.descend(|p| p.parse_unary(allow_struct));
                let span = start.merge(operand.span);
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Unary {
                        op: UnOp::Not,
                        operand: Box::new(operand),
                    },
                    span,
                }
            }
            TokenKind::Minus => {
                let start = self.bump().span;
                // Fold unary `-` directly onto `IntLit` when no postfix op follows so
                // `-9_223_372_036_854_775_808i64` and `-2_147_483_648i32` parse cleanly.
                if let TokenKind::IntLit { value, suffix } = *self.peek()
                    && !matches!(
                        self.peek_at(1),
                        TokenKind::LParen
                            | TokenKind::Dot
                            | TokenKind::LBracket
                            | TokenKind::Question
                            | TokenKind::KwAs
                    )
                {
                    let lit_tok = self.bump();
                    return Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::Literal(Literal::Int {
                            value,
                            negative: true,
                            suffix,
                        }),
                        span: start.merge(lit_tok.span),
                    };
                }

                let operand = self.descend(|p| p.parse_unary(allow_struct));
                let span = start.merge(operand.span);
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Unary {
                        op: UnOp::Neg,
                        operand: Box::new(operand),
                    },
                    span,
                }
            }
            _ => {
                let primary = self.parse_primary(allow_struct);
                self.parse_postfix_tail(primary)
            }
        }
    }

    // A bracket suffix followed by `(` is a generic call, not indexing.
    fn generic_call_suffix(&self) -> bool {
        self.generic_suffix_before(&[TokenKind::LParen])
    }

    fn generic_suffix_before(&self, suffixes: &[TokenKind]) -> bool {
        if self.peek() != &TokenKind::LBracket {
            return false;
        }
        let mut depth = 0usize;
        for (offset, token) in self.tokens[self.pos..].iter().enumerate() {
            match token.kind {
                TokenKind::LBracket => depth += 1,
                TokenKind::RBracket => {
                    depth -= 1;
                    if depth == 0 {
                        return suffixes.contains(self.peek_at(offset + 1));
                    }
                }
                TokenKind::Eof => break,
                _ => {}
            }
        }
        false
    }

    fn parse_postfix_tail(&mut self, mut expr: Expr) -> Expr {
        while self.is_postfix_start() {
            let mut type_args = Vec::new();
            if matches!(
                expr.kind,
                ExprKind::Ident(_) | ExprKind::Field { .. } | ExprKind::EnumVariantPath { .. }
            ) && self.generic_call_suffix()
            {
                self.bump();
                loop {
                    type_args.push(self.parse_base_type());
                    if self.eat(&TokenKind::Comma).is_none() {
                        break;
                    }
                }
                let _ = self.expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN);
            }
            match self.peek() {
                TokenKind::LParen => {
                    self.bump();
                    let mut args = Vec::new();
                    while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
                        let before = self.pos;
                        args.push(self.parse_call_arg());
                        if self.eat(&TokenKind::Comma).is_none() {
                            break;
                        }
                        if self.pos == before {
                            break;
                        }
                    }
                    let end = self
                        .expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or_else(|| self.current_span(), |t| t.span);
                    let span = expr.span.merge(end);
                    expr = Expr {
                        id: self.ids.next_id(),
                        kind: if self.contract_post.is_some()
                            && matches!(&expr.kind, ExprKind::Ident(n) if n.name=="old")
                        {
                            if self.contract_post != Some(true)
                                || !type_args.is_empty()
                                || args.len() != 1
                                || args[0].is_inout
                            {
                                self.error(
                                    ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                                    span,
                                    "old expects one place in ensures",
                                );
                                ExprKind::Unit
                            } else {
                                ExprKind::Old(Box::new(args.remove(0).expr))
                            }
                        } else {
                            ExprKind::Call {
                                type_args,
                                callee: Box::new(expr),
                                args,
                            }
                        },
                        span,
                    };
                }
                TokenKind::Dot => {
                    self.bump();
                    let field = if let TokenKind::IntLit {
                        value,
                        suffix: None,
                    } = self.peek()
                    {
                        Ident {
                            name: value.to_string(),
                            span: self.bump().span,
                        }
                    } else {
                        self.field_ident(ErrorCode::E0102_UNEXPECTED_TOKEN)
                            .unwrap_or_else(|| self.dummy_ident())
                    };
                    let span = expr.span.merge(field.span);
                    expr = Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::Field {
                            inout_receiver: false,
                            base: Box::new(expr),
                            field,
                        },
                        span,
                    };
                }
                TokenKind::LBracket => {
                    self.bump();
                    expr = self.parse_subscript(expr, true);
                }
                TokenKind::Question => {
                    let q = self.bump();
                    let span = expr.span.merge(q.span);
                    expr = Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::Try(Box::new(expr)),
                        span,
                    };
                }
                TokenKind::KwAs => {
                    self.bump();
                    let t_span = self.current_span();
                    let target = if let TokenKind::Ident(name) = self.peek() {
                        if let Some(prim) = parse_prim_type(name) {
                            self.bump();
                            prim
                        } else {
                            let bad = name.clone();
                            self.bump();
                            self.error(
                                ErrorCode::E0108_EXPECTED_TYPE,
                                t_span,
                                format!("expected primitive type after `as`, found `{bad}`"),
                            );
                            PrimType::Int(IntPrim::U64)
                        }
                    } else {
                        let got = self.peek().describe();
                        self.error(
                            ErrorCode::E0108_EXPECTED_TYPE,
                            t_span,
                            format!("expected primitive type after `as`, found {got}"),
                        );
                        PrimType::Int(IntPrim::U64)
                    };
                    let span = expr.span.merge(t_span);
                    expr = Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::Cast {
                            expr: Box::new(expr),
                            target,
                        },
                        span,
                    };
                }
                _ => break,
            }
            if !expr.bounded() {
                self.limit();
                break;
            }
        }
        expr
    }

    fn parse_call_arg(&mut self) -> CallArg {
        let start = self.current_span();
        match self.peek() {
            TokenKind::KwInout => {
                self.bump();
                let expr = self.parse_place_expr(true);
                let span = start.merge(expr.span);
                CallArg {
                    is_inout: true,
                    expr,
                    span,
                }
            }
            TokenKind::KwCopy => {
                let kw_span = self.bump().span;
                self.error(
                    ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                    kw_span,
                    "`copy` is forbidden at call sites; pass a plain expression for `copy` parameters",
                );
                let expr = self.parse_expr();
                let span = kw_span.merge(expr.span);
                CallArg {
                    is_inout: false,
                    expr,
                    span,
                }
            }
            TokenKind::KwLet => {
                let kw_span = self.bump().span;
                self.error(
                    ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                    kw_span,
                    "`let` is forbidden at call sites; pass a plain expression for `let` parameters",
                );
                let expr = self.parse_expr();
                let span = kw_span.merge(expr.span);
                CallArg {
                    is_inout: false,
                    expr,
                    span,
                }
            }
            _ => {
                let expr = self.parse_expr();
                let span = expr.span;
                CallArg {
                    is_inout: false,
                    expr,
                    span,
                }
            }
        }
    }

    // The opening bracket has already been consumed. Only ordinary expressions
    // and inout call arguments permit ranges, never sink places.
    fn parse_subscript(&mut self, base: Expr, allow_range: bool) -> Expr {
        let start = base.span;
        let base = Box::new(base);
        let first = if allow_range && matches!(self.peek(), TokenKind::DotDot) {
            None
        } else {
            Some(Box::new(self.parse_expr()))
        };
        let kind = if allow_range && self.eat(&TokenKind::DotDot).is_some() {
            let end =
                (!matches!(self.peek(), TokenKind::RBracket)).then(|| Box::new(self.parse_expr()));
            ExprKind::Slice {
                base,
                start: first,
                end,
            }
        } else {
            ExprKind::Index {
                base,
                index: first.expect("index or range"),
            }
        };
        let end = self
            .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or_else(|| self.current_span(), |t| t.span);
        Expr {
            id: self.ids.next_id(),
            kind,
            span: start.merge(end),
        }
    }

    fn parse_place_expr(&mut self, allow_range: bool) -> Expr {
        let Some(root) = self.expect_ident(ErrorCode::E0107_EXPECTED_EXPR, "place expression")
        else {
            return Expr {
                id: self.ids.next_id(),
                kind: ExprKind::Unit,
                span: self.current_span(),
            };
        };
        let mut expr = Expr {
            id: self.ids.next_id(),
            span: root.span,
            kind: ExprKind::Ident(root),
        };
        loop {
            match self.peek() {
                TokenKind::Dot => {
                    self.bump();
                    let field = self
                        .field_ident(ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .unwrap_or_else(|| self.dummy_ident());
                    let span = expr.span.merge(field.span);
                    expr = Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::Field {
                            inout_receiver: false,
                            base: Box::new(expr),
                            field,
                        },
                        span,
                    };
                }
                TokenKind::LBracket => {
                    self.bump();
                    expr = self.parse_subscript(expr, allow_range);
                }
                _ => break,
            }
            if !expr.bounded() {
                self.limit();
                break;
            }
        }
        expr
    }

    fn check_positive_int_bounds(&mut self, value: u128, suffix: Option<IntPrim>, span: Span) {
        match suffix {
            Some(IntPrim::I8) if value > i8::MAX as u128 => self.error(
                ErrorCode::E0105_INVALID_INT_LITERAL,
                span,
                "positive i8 literal out of range",
            ),
            Some(IntPrim::I16) if value > i16::MAX as u128 => self.error(
                ErrorCode::E0105_INVALID_INT_LITERAL,
                span,
                "positive i16 literal out of range",
            ),
            Some(IntPrim::I32) if value > i32::MAX as u128 => {
                self.error(
                    ErrorCode::E0105_INVALID_INT_LITERAL,
                    span,
                    "positive integer literal out of range for `i32`",
                );
            }
            Some(IntPrim::I64 | IntPrim::Isize) if value > i64::MAX as u128 => {
                self.error(
                    ErrorCode::E0105_INVALID_INT_LITERAL,
                    span,
                    "positive integer literal out of range for `i64`",
                );
            }
            _ => {}
        }
    }

    fn parse_primary(&mut self, allow_struct: bool) -> Expr {
        if self.is_block_like_start() {
            return self.parse_block_like_expr();
        }

        let start = self.current_span();
        if let TokenKind::Ident(name) = self.peek().clone()
            && matches!(name.as_str(), "config_str" | "config_u64" | "config_bool")
            && matches!(self.peek_at(1), TokenKind::LParen)
            && let Some(settings) = &self.settings
        {
            let value = match (self.peek_at(2), self.peek_at(3)) {
                (TokenKind::StrLit(key), TokenKind::RParen) => settings.config.get(key).cloned(),
                _ => None,
            };
            if matches!(
                (name.as_str(), &value),
                ("config_str", Some(Literal::StaticStr(_)))
                    | ("config_bool", Some(Literal::Bool(_)))
                    | ("config_u64", Some(Literal::Int { .. }))
            ) {
                self.bump();
                self.bump();
                self.bump();
                let end = self.bump().span;
                let span = start.merge(end);
                return Expr {
                    id: self.ids.next_id(),
                    span,
                    kind: ExprKind::Literal(value.unwrap()),
                };
            }
            self.error(
                ErrorCode::E0512_INVALID_CONFIG,
                start,
                "expected a literal key with a matching root config value",
            );
        }
        match self.peek() {
            TokenKind::StrLit(s)
                if self.pos >= 2
                    && matches!(self.tokens[self.pos-2].kind,TokenKind::Ident(ref n) if matches!(n.as_str(),"config_str"|"config_bool"|"config_u64")) =>
            {
                let bytes = s.as_bytes().to_vec();
                self.bump();
                Expr {
                    id: self.ids.next_id(),
                    span: start,
                    kind: ExprKind::Literal(Literal::ByteStr(bytes)),
                }
            }
            TokenKind::IntLit { value, suffix } => {
                let v = *value;
                let s = *suffix;
                let tok = self.bump();
                self.check_positive_int_bounds(v, s, tok.span);
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Literal(Literal::Int {
                        value: v,
                        negative: false,
                        suffix: s,
                    }),
                    span: tok.span,
                }
            }
            TokenKind::KwTrue => {
                let tok = self.bump();
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Literal(Literal::Bool(true)),
                    span: tok.span,
                }
            }
            TokenKind::KwFalse => {
                let tok = self.bump();
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Literal(Literal::Bool(false)),
                    span: tok.span,
                }
            }
            TokenKind::ByteLit(b) => {
                let byte = *b;
                let tok = self.bump();
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Literal(Literal::Byte(byte)),
                    span: tok.span,
                }
            }
            TokenKind::ByteStrLit(_) => {
                let tok = self.bump();
                let TokenKind::ByteStrLit(bytes) = tok.kind else {
                    unreachable!()
                };
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Literal(Literal::ByteStr(bytes)),
                    span: tok.span,
                }
            }
            TokenKind::LParen => {
                self.bump();
                if self.contract_post.is_some()
                    && matches!(self.peek(),TokenKind::Ident(s) if s=="forall" || s=="exists")
                    && matches!(self.peek_at(1), TokenKind::Ident(_))
                {
                    if matches!(self.peek(),TokenKind::Ident(s) if s=="exists") {
                        self.error(
                            ErrorCode::E0703_REFINEMENT_INVALID_PREDICATE,
                            start,
                            "existential quantifiers are unsupported",
                        );
                    }
                    self.bump();
                    let binder = self
                        .expect_ident(ErrorCode::E0102_UNEXPECTED_TOKEN, "binder")
                        .unwrap_or_else(|| self.dummy_ident());
                    self.expect(&TokenKind::KwIn, ErrorCode::E0102_UNEXPECTED_TOKEN);
                    let lo = self.parse_expr();
                    self.expect(&TokenKind::DotDot, ErrorCode::E0102_UNEXPECTED_TOKEN);
                    let hi = self.parse_expr();
                    self.expect(&TokenKind::Colon, ErrorCode::E0102_UNEXPECTED_TOKEN);
                    let body = self.parse_expr();
                    let span = self
                        .expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or(start, |t| start.merge(t.span));
                    Expr {
                        id: self.ids.next_id(),
                        span,
                        kind: ExprKind::Forall {
                            binder,
                            start: Box::new(lo),
                            end: Box::new(hi),
                            body: Box::new(body),
                        },
                    }
                } else if self.eat(&TokenKind::KwInout).is_some() {
                    let base = Box::new(self.parse_place_expr(false));
                    self.expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN);
                    self.expect(&TokenKind::Dot, ErrorCode::E0112_INVALID_CALL_ARG_MODE);
                    let field = self
                        .field_ident(ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .unwrap_or_else(|| self.dummy_ident());
                    if !matches!(self.peek(), TokenKind::LParen) && !self.generic_call_suffix() {
                        self.error(
                            ErrorCode::E0112_INVALID_CALL_ARG_MODE,
                            start,
                            "expected method call after inout receiver",
                        );
                    }
                    Expr {
                        id: self.ids.next_id(),
                        span: start.merge(field.span),
                        kind: ExprKind::Field {
                            base,
                            field,
                            inout_receiver: true,
                        },
                    }
                } else if let Some(rparen) = self.eat(&TokenKind::RParen) {
                    Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::Unit,
                        span: start.merge(rparen.span),
                    }
                } else {
                    let inner = self.parse_expr();
                    if self.eat(&TokenKind::Comma).is_some() {
                        let mut values = vec![inner];
                        while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
                            values.push(self.parse_expr());
                            if self.eat(&TokenKind::Comma).is_none() {
                                break;
                            }
                        }
                        let end = self
                            .expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN)
                            .map_or(start, |t| t.span);
                        self.tuples.insert(values.len(), start);
                        let name = Ident {
                            name: format!("$tuple{}", values.len()),
                            span: start,
                        };
                        let fields = values
                            .into_iter()
                            .enumerate()
                            .map(|(i, value)| StructFieldInit {
                                name: Ident {
                                    name: i.to_string(),
                                    span: value.span,
                                },
                                span: value.span,
                                value,
                            })
                            .collect();
                        return Expr {
                            id: self.ids.next_id(),
                            kind: ExprKind::StructLit {
                                name,
                                fields,
                                type_args: Vec::new(),
                            },
                            span: start.merge(end),
                        };
                    }
                    let end = self
                        .expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or(inner.span, |t| t.span);
                    let mut expr = inner;
                    expr.span = start.merge(end);
                    expr
                }
            }
            TokenKind::LBracket => {
                self.bump();
                if let Some(rbracket) = self.eat(&TokenKind::RBracket) {
                    return Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::ArrayLit(Vec::new()),
                        span: start.merge(rbracket.span),
                    };
                }
                let first = self.parse_expr();
                if self.eat(&TokenKind::Semi).is_some() {
                    let len = self.parse_fixed_len();
                    let end = self
                        .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or_else(|| self.current_span(), |t| t.span);
                    Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::ArrayRepeat {
                            value: Box::new(first),
                            len,
                        },
                        span: start.merge(end),
                    }
                } else {
                    let mut elems = vec![first];
                    while self.eat(&TokenKind::Comma).is_some() {
                        if matches!(self.peek(), TokenKind::RBracket | TokenKind::Eof) {
                            break;
                        }
                        elems.push(self.parse_expr());
                    }
                    let end = self
                        .expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or_else(|| self.current_span(), |t| t.span);
                    Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::ArrayLit(elems),
                        span: start.merge(end),
                    }
                }
            }
            TokenKind::Ident(_) => {
                let tok = self.bump();
                let TokenKind::Ident(name) = tok.kind else {
                    unreachable!()
                };
                let ident = Ident {
                    name,
                    span: tok.span,
                };
                let mut type_args = Vec::new();
                let suffixes = if allow_struct {
                    &[TokenKind::ColonColon, TokenKind::LBrace][..]
                } else {
                    &[TokenKind::ColonColon][..]
                };
                if self.generic_suffix_before(suffixes) {
                    self.bump();
                    loop {
                        type_args.push(self.parse_base_type());
                        if self.eat(&TokenKind::Comma).is_none() {
                            break;
                        }
                    }
                    let _ = self.expect(&TokenKind::RBracket, ErrorCode::E0102_UNEXPECTED_TOKEN);
                }
                if self.eat(&TokenKind::ColonColon).is_some() {
                    let variant = self
                        .expect_ident(ErrorCode::E0102_UNEXPECTED_TOKEN, "enum variant name")
                        .unwrap_or_else(|| self.dummy_ident());
                    let span = ident.span.merge(variant.span);
                    Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::EnumVariantPath {
                            type_args,
                            enum_name: ident,
                            variant,
                        },
                        span,
                    }
                } else if allow_struct && self.eat(&TokenKind::LBrace).is_some() {
                    let mut fields = Vec::new();
                    while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                        let before = self.pos;
                        let Some(f_name) = self.field_ident(ErrorCode::E0102_UNEXPECTED_TOKEN)
                        else {
                            break;
                        };
                        let _ = self.expect(&TokenKind::Colon, ErrorCode::E0102_UNEXPECTED_TOKEN);
                        let value = self.parse_expr();
                        let f_span = f_name.span.merge(value.span);
                        fields.push(StructFieldInit {
                            name: f_name,
                            value,
                            span: f_span,
                        });
                        if self.eat(&TokenKind::Comma).is_none() {
                            break;
                        }
                        if self.pos == before {
                            break;
                        }
                    }
                    let end = self
                        .expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or_else(|| self.current_span(), |t| t.span);
                    Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::StructLit {
                            type_args,
                            name: ident,
                            fields,
                        },
                        span: start.merge(end),
                    }
                } else {
                    Expr {
                        id: self.ids.next_id(),
                        span: ident.span,
                        kind: ExprKind::Ident(ident),
                    }
                }
            }
            _ => {
                let span = self.current_span();
                let got = self.peek().describe();
                self.error(
                    ErrorCode::E0107_EXPECTED_EXPR,
                    span,
                    format!("expected expression, found {got}"),
                );
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Unit,
                    span,
                }
            }
        }
    }

    fn parse_block_like_expr(&mut self) -> Expr {
        match self.peek() {
            TokenKind::KwIf => self.parse_if_expr(),
            TokenKind::KwMatch => self.parse_match_expr(),
            TokenKind::KwWhile => self.parse_while_expr(),
            TokenKind::KwLoop => self.parse_loop_expr(),
            TokenKind::KwFor => self.parse_for_expr(),
            TokenKind::LBrace => {
                let block = self.parse_block();
                let span = block.span;
                Expr {
                    id: self.ids.next_id(),
                    kind: ExprKind::Block(block),
                    span,
                }
            }
            _ => unreachable!("is_block_like_start checked"),
        }
    }

    fn parse_if_expr(&mut self) -> Expr {
        let start = self.bump().span; // consume `if`
        let cond = self.parse_expr_no_struct();
        let then_block = self.parse_block();
        let mut end = then_block.span;
        let else_branch = if self.eat(&TokenKind::KwElse).is_some() {
            if matches!(self.peek(), TokenKind::KwIf) {
                let else_if = self.descend(Self::parse_if_expr);
                end = else_if.span;
                Some(ElseBranch::If(Box::new(else_if)))
            } else {
                let else_block = self.parse_block();
                end = else_block.span;
                Some(ElseBranch::Block(else_block))
            }
        } else {
            None
        };

        Expr {
            id: self.ids.next_id(),
            kind: ExprKind::If {
                cond: Box::new(cond),
                then_block,
                else_branch,
            },
            span: start.merge(end),
        }
    }

    fn parse_match_expr(&mut self) -> Expr {
        let start = self.bump().span; // consume `match`
        let scrutinee = self.parse_expr_no_struct();
        let mut arms = Vec::new();

        if self
            .expect(&TokenKind::LBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .is_some()
        {
            while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                let before = self.pos;
                let arm_start = self.current_span();
                let pattern = self.parse_pattern();
                let _ = self.expect(&TokenKind::FatArrow, ErrorCode::E0102_UNEXPECTED_TOKEN);
                let body = if let Some(ret) = self.eat(&TokenKind::KwReturn) {
                    let value = if matches!(self.peek(), TokenKind::Comma | TokenKind::RBrace) {
                        None
                    } else {
                        Some(self.parse_expr())
                    };
                    let span = value.as_ref().map_or(ret.span, |v| ret.span.merge(v.span));
                    let stmt = Stmt {
                        id: self.ids.next_id(),
                        kind: StmtKind::Return(value),
                        span,
                    };
                    Expr {
                        id: self.ids.next_id(),
                        kind: ExprKind::Block(Block {
                            id: self.ids.next_id(),
                            stmts: vec![stmt],
                            tail: None,
                            span,
                        }),
                        span,
                    }
                } else {
                    self.parse_expr()
                };
                let arm_end = if matches!(self.peek(), TokenKind::RBrace) {
                    body.span
                } else if let Some(comma) = self.eat(&TokenKind::Comma) {
                    comma.span
                } else {
                    let span = self.current_span();
                    let got = self.peek().describe();
                    self.error(
                        ErrorCode::E0102_UNEXPECTED_TOKEN,
                        span,
                        format!("expected `,` after match arm, found {got}"),
                    );
                    if matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                        arms.push(MatchArm {
                            id: self.ids.next_id(),
                            pattern,
                            body,
                            span: arm_start.merge(span),
                        });
                        break;
                    }
                    // Recover cleanly to the end of this arm (`,` or `}`).
                    while !matches!(
                        self.peek(),
                        TokenKind::Comma | TokenKind::RBrace | TokenKind::Eof
                    ) {
                        self.bump();
                    }
                    let _ = self.eat(&TokenKind::Comma);
                    body.span
                };
                arms.push(MatchArm {
                    id: self.ids.next_id(),
                    pattern,
                    body,
                    span: arm_start.merge(arm_end),
                });
                if self.pos == before {
                    self.bump();
                }
            }
        }

        let end = self
            .expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
            .map_or_else(|| self.current_span(), |t| t.span);

        Expr {
            id: self.ids.next_id(),
            kind: ExprKind::Match {
                scrutinee: Box::new(scrutinee),
                arms,
            },
            span: start.merge(end),
        }
    }

    fn parse_invariants(&mut self) -> Vec<Expr> {
        let mut clauses = Vec::new();
        while matches!(self.peek(), TokenKind::Ident(s) if s == "invariant") {
            self.bump();
            if !matches!(self.peek(), TokenKind::LParen) {
                self.expect(&TokenKind::LParen, ErrorCode::E0102_UNEXPECTED_TOKEN);
                break;
            }
            let saved = self.contract_post.replace(false);
            clauses.push(self.parse_expr_no_struct());
            self.contract_post = saved;
        }
        clauses
    }

    fn parse_decreases(&mut self, allowed: bool) -> Option<Box<Expr>> {
        let mut measure = None;
        while matches!(self.peek(),TokenKind::Ident(s) if s=="decreases") {
            let span = self.bump().span;
            if !allowed || measure.is_some() {
                self.error(
                    ErrorCode::E0102_UNEXPECTED_TOKEN,
                    span,
                    if allowed {
                        "duplicate decreases clause"
                    } else {
                        "only while loops accept decreases"
                    },
                );
            }
            measure = self.parse_decreases_measure();
        }
        measure
    }

    fn parse_decreases_measure(&mut self) -> Option<Box<Expr>> {
        self.expect(&TokenKind::LParen, ErrorCode::E0102_UNEXPECTED_TOKEN)?;
        let saved = self.contract_post.replace(false);
        let measure = Box::new(self.parse_expr());
        self.contract_post = saved;
        let _ = self.expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN);
        Some(measure)
    }

    fn parse_while_expr(&mut self) -> Expr {
        let start = self.bump().span; // consume `while`
        let cond = self.parse_expr_no_struct();
        let invariants = self.parse_invariants();
        let decreases = self.parse_decreases(true);
        let body = self.parse_block();
        let span = start.merge(body.span);
        Expr {
            id: self.ids.next_id(),
            kind: ExprKind::While {
                decreases,
                invariants,
                cond: Box::new(cond),
                body,
            },
            span,
        }
    }

    fn parse_loop_expr(&mut self) -> Expr {
        let start = self.bump().span; // consume `loop`
        self.parse_decreases(false);
        let body = self.parse_block();
        let span = start.merge(body.span);
        Expr {
            id: self.ids.next_id(),
            kind: ExprKind::Loop { body },
            span,
        }
    }

    fn parse_for_expr(&mut self) -> Expr {
        let start = self.bump().span; // consume `for`
        let binding = self
            .expect_ident(ErrorCode::E0111_EXPECTED_PATTERN, "loop variable name")
            .unwrap_or_else(|| self.dummy_ident());
        let _ = self.expect(&TokenKind::KwIn, ErrorCode::E0102_UNEXPECTED_TOKEN);
        let range_start = self.parse_expr_no_struct();
        let _ = self.expect(&TokenKind::DotDot, ErrorCode::E0102_UNEXPECTED_TOKEN);
        let range_end = self.parse_expr_no_struct();
        let invariants = self.parse_invariants();
        self.parse_decreases(false);
        let body = self.parse_block();
        let span = start.merge(body.span);
        Expr {
            id: self.ids.next_id(),
            kind: ExprKind::ForRange {
                invariants,
                binding,
                start: Box::new(range_start),
                end: Box::new(range_end),
                body,
            },
            span,
        }
    }

    // ------------------------------------------------------------------
    // Patterns
    // ------------------------------------------------------------------

    fn parse_pattern(&mut self) -> Pattern {
        if self.depth > crate::MAX_PARSE_DEPTH {
            self.limit();
            return Pattern {
                id: self.ids.next_id(),
                kind: PatternKind::Wildcard,
                span: self.current_span(),
            };
        }
        self.depth += 1;
        let result = self.pattern_contents();
        self.depth -= 1;
        result
    }
    fn pattern_contents(&mut self) -> Pattern {
        let start = self.current_span();
        match self.peek() {
            TokenKind::Underscore => {
                let tok = self.bump();
                Pattern {
                    id: self.ids.next_id(),
                    kind: PatternKind::Wildcard,
                    span: tok.span,
                }
            }
            TokenKind::Minus => {
                if let TokenKind::IntLit { value, suffix } = *self.peek_at(1) {
                    self.bump(); // -
                    let lit_tok = self.bump();
                    Pattern {
                        id: self.ids.next_id(),
                        kind: PatternKind::Literal(Literal::Int {
                            value,
                            negative: true,
                            suffix,
                        }),
                        span: start.merge(lit_tok.span),
                    }
                } else {
                    let span = self.current_span();
                    self.error(
                        ErrorCode::E0111_EXPECTED_PATTERN,
                        span,
                        "expected integer literal after `-` in pattern",
                    );
                    Pattern {
                        id: self.ids.next_id(),
                        kind: PatternKind::Wildcard,
                        span,
                    }
                }
            }
            TokenKind::IntLit { value, suffix } => {
                let v = *value;
                let s = *suffix;
                let tok = self.bump();
                self.check_positive_int_bounds(v, s, tok.span);
                Pattern {
                    id: self.ids.next_id(),
                    kind: PatternKind::Literal(Literal::Int {
                        value: v,
                        negative: false,
                        suffix: s,
                    }),
                    span: tok.span,
                }
            }
            TokenKind::KwTrue => {
                let tok = self.bump();
                Pattern {
                    id: self.ids.next_id(),
                    kind: PatternKind::Literal(Literal::Bool(true)),
                    span: tok.span,
                }
            }
            TokenKind::KwFalse => {
                let tok = self.bump();
                Pattern {
                    id: self.ids.next_id(),
                    kind: PatternKind::Literal(Literal::Bool(false)),
                    span: tok.span,
                }
            }
            TokenKind::ByteLit(b) => {
                let byte = *b;
                let tok = self.bump();
                Pattern {
                    id: self.ids.next_id(),
                    kind: PatternKind::Literal(Literal::Byte(byte)),
                    span: tok.span,
                }
            }
            TokenKind::ByteStrLit(_) => {
                let tok = self.bump();
                let TokenKind::ByteStrLit(bytes) = tok.kind else {
                    unreachable!()
                };
                Pattern {
                    id: self.ids.next_id(),
                    kind: PatternKind::Literal(Literal::ByteStr(bytes)),
                    span: tok.span,
                }
            }
            TokenKind::Ident(_) => {
                let tok = self.bump();
                let TokenKind::Ident(name) = tok.kind else {
                    unreachable!()
                };
                let ident = Ident {
                    name,
                    span: tok.span,
                };
                let short = matches!(ident.name.as_str(), "Ok" | "Err")
                    && matches!(self.peek(), TokenKind::LParen);
                if short || self.eat(&TokenKind::ColonColon).is_some() {
                    let (ident, variant) = if short {
                        (
                            Ident {
                                name: "Result".into(),
                                span: ident.span,
                            },
                            ident,
                        )
                    } else {
                        (
                            ident,
                            self.expect_ident(
                                ErrorCode::E0111_EXPECTED_PATTERN,
                                "enum variant name",
                            )
                            .unwrap_or_else(|| self.dummy_ident()),
                        )
                    };
                    let mut end = variant.span;
                    let mut args = Vec::new();
                    if self.eat(&TokenKind::LParen).is_some() {
                        while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
                            let before = self.pos;
                            args.push(self.parse_pattern());
                            if self.eat(&TokenKind::Comma).is_none() {
                                break;
                            }
                            if self.pos == before {
                                break;
                            }
                        }
                        end = self
                            .expect(&TokenKind::RParen, ErrorCode::E0102_UNEXPECTED_TOKEN)
                            .map_or_else(|| self.current_span(), |t| t.span);
                    }
                    Pattern {
                        id: self.ids.next_id(),
                        kind: PatternKind::EnumVariant {
                            enum_name: ident,
                            variant,
                            args,
                        },
                        span: start.merge(end),
                    }
                } else if self.eat(&TokenKind::LBrace).is_some() {
                    let mut fields = Vec::new();
                    while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
                        let before = self.pos;
                        let Some(f_name) = self.field_ident(ErrorCode::E0111_EXPECTED_PATTERN)
                        else {
                            break;
                        };
                        let f_start = f_name.span;
                        let (pat, f_end) = if self.eat(&TokenKind::Colon).is_some() {
                            let p = self.parse_pattern();
                            let p_span = p.span;
                            (Some(p), p_span)
                        } else {
                            if f_name.name == "cap" {
                                self.error(
                                    ErrorCode::E0111_EXPECTED_PATTERN,
                                    f_start,
                                    "`cap` field pattern requires `: <pattern>`",
                                );
                            }
                            (None, f_start)
                        };
                        fields.push(StructFieldPattern {
                            name: f_name,
                            pattern: pat,
                            span: f_start.merge(f_end),
                        });
                        if self.eat(&TokenKind::Comma).is_none() {
                            break;
                        }
                        if self.pos == before {
                            break;
                        }
                    }
                    let end = self
                        .expect(&TokenKind::RBrace, ErrorCode::E0102_UNEXPECTED_TOKEN)
                        .map_or_else(|| self.current_span(), |t| t.span);
                    Pattern {
                        id: self.ids.next_id(),
                        kind: PatternKind::Struct {
                            name: ident,
                            fields,
                        },
                        span: start.merge(end),
                    }
                } else {
                    Pattern {
                        id: self.ids.next_id(),
                        span: ident.span,
                        kind: PatternKind::Ident(ident),
                    }
                }
            }
            _ => {
                let span = self.current_span();
                let got = self.peek().describe();
                self.error(
                    ErrorCode::E0111_EXPECTED_PATTERN,
                    span,
                    format!("expected pattern, found {got}"),
                );
                Pattern {
                    id: self.ids.next_id(),
                    kind: PatternKind::Wildcard,
                    span,
                }
            }
        }
    }
}

enum ReprAttr {
    C,
    Int(IntPrim),
}

fn parse_prim_type(name: &str) -> Option<PrimType> {
    if name == "bool" {
        Some(PrimType::Bool)
    } else {
        match name {
            "f16" => Some(PrimType::Float(silex_ast::FloatPrim::F16)),
            "bf16" => Some(PrimType::Float(silex_ast::FloatPrim::Bf16)),
            "f32" => Some(PrimType::Float(silex_ast::FloatPrim::F32)),
            "f64" => Some(PrimType::Float(silex_ast::FloatPrim::F64)),
            "v4f32" => Some(PrimType::Vector(silex_ast::VectorPrim::V4F32)),
            "v8f32" => Some(PrimType::Vector(silex_ast::VectorPrim::V8F32)),
            "v8bf16" => Some(PrimType::Vector(silex_ast::VectorPrim::V8Bf16)),
            "v8f16" => Some(PrimType::Vector(silex_ast::VectorPrim::V8F16)),
            "v16i8" => Some(PrimType::Vector(silex_ast::VectorPrim::V16I8)),
            "v4i32" => Some(PrimType::Vector(silex_ast::VectorPrim::V4I32)),
            _ => parse_int_prim(name).map(PrimType::Int),
        }
    }
}

/// Exact 9-level Pratt precedence table (highest to lowest):
/// 1. `* / %`   -> (17, 18)
/// 2. `+ -`     -> (15, 16)
/// 3. `<< >>`   -> (13, 14)
/// 4. `&`       -> (11, 12)
/// 5. `^`       -> (9, 10)
/// 6. `|`       -> (7, 8)
/// 7. `== != < <= > >=` -> (5, 6) (non-assoc enforced in `parse_pratt_from`)
/// 8. `&&`      -> (3, 4)
/// 9. `||`      -> (1, 2)
fn infix_bp(kind: &TokenKind) -> Option<(BinOp, u8, u8)> {
    Some(match kind {
        TokenKind::Star => (BinOp::Mul, 17, 18),
        TokenKind::Slash => (BinOp::Div, 17, 18),
        TokenKind::Percent => (BinOp::Rem, 17, 18),
        TokenKind::Plus => (BinOp::Add, 15, 16),
        TokenKind::Minus => (BinOp::Sub, 15, 16),
        TokenKind::Shl => (BinOp::Shl, 13, 14),
        TokenKind::Shr => (BinOp::Shr, 13, 14),
        TokenKind::Amp => (BinOp::BitAnd, 11, 12),
        TokenKind::Caret => (BinOp::BitXor, 9, 10),
        TokenKind::Pipe => (BinOp::BitOr, 7, 8),
        TokenKind::EqEq => (BinOp::Eq, 5, 6),
        TokenKind::BangEq => (BinOp::Ne, 5, 6),
        TokenKind::Lt => (BinOp::Lt, 5, 6),
        TokenKind::LtEq => (BinOp::Le, 5, 6),
        TokenKind::Gt => (BinOp::Gt, 5, 6),
        TokenKind::GtEq => (BinOp::Ge, 5, 6),
        TokenKind::AmpAmp => (BinOp::And, 3, 4),
        TokenKind::PipePipe => (BinOp::Or, 1, 2),
        _ => return None,
    })
}

const fn is_comparison(op: BinOp) -> bool {
    matches!(
        op,
        BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
    )
}
