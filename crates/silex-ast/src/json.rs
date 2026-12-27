//! Deterministic JSON AST serializer (`silexc parse --ast=json`).

use silex_diag::json::JsonWriter;

use crate::{
    BaseType, BaseTypeKind, Block, CallArg, ConstDecl, ElseBranch, EnumDecl, ExportFnDecl, Expr,
    ExprKind, ExternBlock, FnDecl, ImportDecl, Literal, Module, Param, Pattern, PatternKind,
    SpacedType, Stmt, StmtKind, StructDecl, TopItem, TypeAlias,
};

pub fn module_to_json(module: &Module) -> String {
    let mut w = JsonWriter::new();
    w.begin_object();
    w.field_u64("schema_version", 1);
    w.field_str("kind", "Module");
    w.field_u64("id", u64::from(module.id.0));
    w.key("path");
    w.begin_array();
    for seg in &module.path {
        w.str_val(&seg.name);
    }
    w.end_array();
    w.key("imports");
    w.begin_array();
    for imp in &module.imports {
        write_import(&mut w, imp);
    }
    w.end_array();
    w.key("items");
    w.begin_array();
    for item in &module.items {
        write_item(&mut w, item);
    }
    w.end_array();
    w.end_object();
    w.finish()
}

fn write_import(w: &mut JsonWriter, imp: &ImportDecl) {
    w.begin_object();
    w.field_str("kind", "Import");
    w.key("path");
    w.begin_array();
    for seg in &imp.path {
        w.str_val(&seg.name);
    }
    w.end_array();
    w.key("names");
    w.begin_array();
    for n in &imp.names {
        w.str_val(&n.name);
    }
    w.end_array();
    w.end_object();
}

fn generics(w: &mut JsonWriter, params: &[crate::GenericParam]) {
    w.key("type_params");
    w.begin_array();
    for tp in params {
        if !tp.bounds.is_empty() {
            w.begin_object();
            w.field_str("name", &tp.name);
            w.key("bounds");
            w.begin_array();
            for b in &tp.bounds {
                if b.equalities.is_empty() {
                    write_base_type(w, b);
                    continue;
                }
                w.begin_object();
                w.key("trait");
                write_base_type(w, b);
                w.key("equalities");
                w.begin_array();
                for eq in &b.equalities {
                    w.begin_object();
                    w.field_str("name", &eq.name.name);
                    w.key("type");
                    write_base_type(w, &eq.ty.base);
                    w.end_object();
                }
                w.end_array();
                w.end_object();
            }
            w.end_array();
            w.end_object();
        } else if tp.is_const {
            w.begin_object();
            w.field_str("name", &tp.name);
            w.field_str("const_type", "usize");
            w.end_object();
        } else {
            w.str_val(&tp.name);
        }
    }
    w.end_array();
}
fn write_item(w: &mut JsonWriter, item: &TopItem) {
    match item {
        TopItem::Trait(t) => {
            w.begin_object();
            w.field_str("kind", "Trait");
            w.field_str("name", &t.name.name);
            w.field_bool("pub", t.is_pub);
            generics(w, &t.type_params);
            w.key("consts");
            w.begin_array();
            for c in &t.consts {
                w.begin_object();
                w.field_str("name", &c.name.name);
                w.key("ty");
                write_base_type(w, &c.ty);
                w.end_object();
            }
            w.end_array();
            w.key("assoc_types");
            w.begin_array();
            for a in &t.assoc_types {
                w.begin_object();
                w.field_str("name", &a.name);
                if !a.bounds.is_empty() {
                    w.key("bounds");
                    w.begin_array();
                    for bound in &a.bounds {
                        write_base_type(w, bound);
                    }
                    w.end_array();
                }
                w.end_object();
            }
            w.end_array();
            w.key("methods");
            w.begin_array();
            for m in &t.methods {
                w.begin_object();
                w.field_str("name", &m.name.name);
                generics(w, &m.type_params);
                w.key("params");
                write_params(w, &m.params);
                write_contracts(w, m.return_refinement.as_deref(), &m.requires, &m.ensures);
                w.key("ret");
                if let Some(r) = &m.ret {
                    write_spaced_type(w, r);
                } else {
                    w.null_val();
                }
                if let Some(body) = &m.body {
                    w.key("body");
                    write_block(w, body);
                }
                w.end_object();
            }
            w.end_array();
            w.end_object();
        }
        TopItem::Impl(t) => {
            w.begin_object();
            w.field_str("kind", "Impl");
            generics(w, &t.type_params);
            if let Some(r) = &t.trait_ref {
                w.key("trait_ref");
                write_base_type(w, r);
            }
            w.key("target");
            write_base_type(w, &t.target);
            w.key("consts");
            w.begin_array();
            for c in &t.consts {
                write_const(w, c);
            }
            w.end_array();
            w.key("assoc_types");
            w.begin_array();
            for a in &t.assoc_types {
                w.begin_object();
                w.field_str("name", &a.name.name);
                w.key("ty");
                write_spaced_type(w, &a.ty);
                w.end_object();
            }
            w.end_array();
            w.key("methods");
            w.begin_array();
            for f in &t.methods {
                write_fn(w, f);
            }
            w.end_array();
            w.end_object();
        }
        TopItem::Struct(s) => write_struct(w, s),
        TopItem::Enum(e) => write_enum(w, e),
        TopItem::TypeAlias(t) => write_type_alias(w, t),
        TopItem::Const(c) => write_const(w, c),
        TopItem::Fn(f) => write_fn(w, f),
        TopItem::Test(t) => {
            w.begin_object();
            w.field_str("kind", "Test");
            if !t.params.is_empty() {
                w.key("params");
                write_params(w, &t.params);
            }
            w.field_str("name", &t.name);
            w.key("body");
            write_block(w, &t.body);
            w.end_object();
        }
        TopItem::ExportFn(f) => write_export_fn(w, f),
        TopItem::ExternBlock(b) => write_extern_block(w, b),
    }
}

fn write_struct(w: &mut JsonWriter, s: &StructDecl) {
    w.begin_object();
    w.field_str("kind", "Struct");
    w.field_str("name", &s.name.name);
    w.field_bool("pub", s.is_pub);
    w.field_bool("scoped", s.is_scoped);
    w.field_bool("repr_c", s.is_repr_c);
    if let Some(alignment) = s.alignment {
        w.field_u64("alignment", alignment);
    }
    w.field_bool("linear", s.is_linear);
    if let Some(e) = &s.constraint {
        w.key("constraint");
        write_expr(w, e);
    }
    w.key("type_params");
    w.begin_array();
    for tp in &s.type_params {
        if tp.is_const {
            w.begin_object();
            w.field_str("name", &tp.name);
            w.field_str("const_type", "usize");
            w.end_object();
        } else {
            w.str_val(&tp.name);
        }
    }
    w.end_array();
    w.key("fields");
    w.begin_array();
    for f in &s.fields {
        w.begin_object();
        w.field_str("name", &f.name.name);
        w.field_bool("pub", f.is_pub);
        w.key("ty");
        write_spaced_type(w, &f.ty);
        w.end_object();
    }
    w.end_array();
    w.end_object();
}

fn write_enum(w: &mut JsonWriter, e: &EnumDecl) {
    w.begin_object();
    w.field_str("kind", "Enum");
    w.field_str("name", &e.name.name);
    w.field_bool("pub", e.is_pub);
    w.field_opt_str("repr", e.repr_int.map(crate::IntPrim::as_str));
    w.field_bool("linear", e.is_linear);
    w.key("type_params");
    w.begin_array();
    for tp in &e.type_params {
        if tp.is_const {
            w.begin_object();
            w.field_str("name", &tp.name);
            w.field_str("const_type", "usize");
            w.end_object();
        } else {
            w.str_val(&tp.name);
        }
    }
    w.end_array();
    w.key("variants");
    w.begin_array();
    for v in &e.variants {
        w.begin_object();
        w.field_str("name", &v.name.name);
        w.key("fields");
        w.begin_array();
        for f in &v.fields {
            write_base_type(w, f);
        }
        w.end_array();
        w.end_object();
    }
    w.end_array();
    w.end_object();
}

fn write_type_alias(w: &mut JsonWriter, t: &TypeAlias) {
    w.begin_object();
    w.field_str("kind", "TypeAlias");
    w.field_str("name", &t.name.name);
    w.field_bool("pub", t.is_pub);
    w.key("target");
    write_base_type(w, &t.target);
    if let Some(predicate) = &t.refinement {
        w.key("refinement");
        write_expr(w, predicate);
    }
    w.end_object();
}

fn write_const(w: &mut JsonWriter, c: &ConstDecl) {
    w.begin_object();
    w.field_str("kind", "Const");
    w.field_str("name", &c.name.name);
    w.field_bool("pub", c.is_pub);
    w.key("ty");
    write_base_type(w, &c.ty);
    w.key("value");
    write_expr(w, &c.value);
    w.end_object();
}

fn write_fn(w: &mut JsonWriter, f: &FnDecl) {
    w.begin_object();
    w.field_str("kind", "Fn");
    if f.is_comptime {
        w.field_bool("is_comptime", true);
    }
    if f.is_kernel {
        w.field_bool("is_kernel", true);
    }
    w.field_str("name", &f.name.name);
    w.field_bool("pub", f.is_pub);
    generics(w, &f.type_params);
    w.key("params");
    write_params(w, &f.params);
    write_contracts(w, f.return_refinement.as_deref(), &f.requires, &f.ensures);
    if let Some(e) = &f.decreases {
        w.key("decreases");
        write_expr(w, e);
    }
    w.key("ret");
    match &f.ret {
        Some(r) => write_spaced_type(w, r),
        None => w.null_val(),
    }
    w.key("body");
    write_block(w, &f.body);
    w.end_object();
}

fn write_export_fn(w: &mut JsonWriter, f: &ExportFnDecl) {
    w.begin_object();
    w.field_str("kind", "ExportFn");
    w.field_str("name", &f.name.name);
    w.key("params");
    write_params(w, &f.params);
    write_contracts(w, f.return_refinement.as_deref(), &f.requires, &f.ensures);
    if let Some(e) = &f.decreases {
        w.key("decreases");
        write_expr(w, e);
    }
    w.key("ret");
    match &f.ret {
        Some(r) => write_spaced_type(w, r),
        None => w.null_val(),
    }
    w.key("body");
    write_block(w, &f.body);
    w.end_object();
}

fn write_extern_block(w: &mut JsonWriter, b: &ExternBlock) {
    w.begin_object();
    w.field_str("kind", "ExternBlock");
    w.key("caps");
    w.begin_array();
    for c in &b.caps {
        w.str_val(&c.as_str());
    }
    w.end_array();
    w.key("fns");
    w.begin_array();
    for f in &b.fns {
        w.begin_object();
        w.field_str("name", &f.name.name);
        w.field_bool("pub", f.is_pub);
        w.key("params");
        write_params(w, &f.params);
        write_contracts(w, f.return_refinement.as_deref(), &f.requires, &f.ensures);
        w.key("ret");
        match &f.ret {
            Some(r) => write_spaced_type(w, r),
            None => w.null_val(),
        }
        w.end_object();
    }
    w.end_array();
    w.end_object();
}

fn write_params(w: &mut JsonWriter, params: &[Param]) {
    w.begin_array();
    for p in params {
        w.begin_object();
        w.field_str("mode", p.mode.as_str());
        w.field_str("name", &p.name.name);
        w.key("ty");
        write_spaced_type(w, &p.ty);
        w.end_object();
    }
    w.end_array();
}

fn write_spaced_type(w: &mut JsonWriter, ty: &SpacedType) {
    w.begin_object();
    w.key("base");
    write_base_type(w, &ty.base);
    w.field_opt_str("space", ty.space.map(crate::MemorySpace::as_str));
    w.end_object();
}

fn write_base_type(w: &mut JsonWriter, ty: &BaseType) {
    w.begin_object();
    match &ty.kind {
        BaseTypeKind::ConstValue(n) => {
            w.field_str("kind", "ConstValue");
            w.field_u64("value", *n);
        }
        BaseTypeKind::Prim(p) => {
            w.field_str("kind", "Prim");
            w.field_str("name", p.as_str());
        }
        BaseTypeKind::Arena { capacity } => {
            w.field_str("kind", "Arena");
            w.field_u64("capacity", *capacity);
        }
        BaseTypeKind::Never => w.field_str("kind", "!"),
        BaseTypeKind::Unit => {
            w.field_str("kind", "Unit");
        }
        BaseTypeKind::Array { elem, len } => {
            w.field_str("kind", "Array");
            w.key("elem");
            write_base_type(w, elem);
            match len {
                crate::ArrayLen::Literal(n) => w.field_u64("len", *n),
                crate::ArrayLen::Named(id) => w.field_str("len", &id.name),
                crate::ArrayLen::Associated { base, member } => {
                    w.field_str("len", &format!("{}::{}", base.name, member.name));
                }
            }
        }
        BaseTypeKind::Slice(elem) => {
            w.field_str("kind", "Slice");
            w.key("elem");
            write_base_type(w, elem);
        }
        BaseTypeKind::MutSlice(elem) => {
            w.field_str("kind", "MutSlice");
            w.key("elem");
            write_base_type(w, elem);
        }
        BaseTypeKind::Cap(cap) => {
            w.field_str("kind", "Cap");
            w.field_str("cap", &cap.as_str());
        }
        BaseTypeKind::ProcHandle(kind, policy) => {
            w.field_str("kind", &format!("{kind:?}"));
            w.field_str("policy", &policy.as_str());
        }
        BaseTypeKind::NetHandle(kind, policy) => {
            w.field_str("kind", &format!("{kind:?}"));
            w.field_str("policy", &policy.as_str());
        }
        BaseTypeKind::MmapRo(policy) => {
            w.field_str("kind", "MmapRo");
            w.field_str("policy", &policy.as_str());
        }
        BaseTypeKind::FileHandle(policy) => {
            w.field_str("kind", "FileHandle");
            w.field_str("policy", &policy.as_str());
        }
        BaseTypeKind::WasiFd(root) => {
            w.field_str("kind", "WasiFd");
            w.field_str("root", root);
        }
        BaseTypeKind::RootCap => {
            w.field_str("kind", "RootCap");
        }
        BaseTypeKind::AssocProj { base, member, tail } => {
            w.field_str("kind", "AssocProj");
            if !tail.is_empty() {
                w.key("tail");
                w.begin_array();
                for m in tail {
                    w.str_val(&m.name);
                }
                w.end_array();
            }
            w.field_str("base", &base.name);
            w.field_str("member", &member.name);
        }
        BaseTypeKind::Named { name, args } => {
            w.field_str("kind", "Named");
            w.field_str("name", &name.name);
            w.key("args");
            w.begin_array();
            for a in args {
                write_base_type(w, a);
            }
            w.end_array();
        }
    }
    w.end_object();
}

fn write_block(w: &mut JsonWriter, b: &Block) {
    w.begin_object();
    w.field_str("kind", "Block");
    w.key("stmts");
    w.begin_array();
    for s in &b.stmts {
        write_stmt(w, s);
    }
    w.end_array();
    w.key("tail");
    match &b.tail {
        Some(e) => write_expr(w, e),
        None => w.null_val(),
    }
    w.end_object();
}

fn write_stmt(w: &mut JsonWriter, s: &Stmt) {
    w.begin_object();
    match &s.kind {
        StmtKind::Let { pattern, ty, init } => {
            w.field_str("kind", "Let");
            w.key("pattern");
            write_pattern(w, pattern);
            w.key("ty");
            match ty {
                Some(t) => write_spaced_type(w, t),
                None => w.null_val(),
            }
            w.key("init");
            write_expr(w, init);
        }
        StmtKind::Var { name, ty, init } => {
            w.field_str("kind", "Var");
            w.field_str("name", &name.name);
            w.key("ty");
            match ty {
                Some(t) => write_spaced_type(w, t),
                None => w.null_val(),
            }
            w.key("init");
            write_expr(w, init);
        }
        StmtKind::Assign { target, value } => {
            w.field_str("kind", "Assign");
            w.key("target");
            write_expr(w, target);
            w.key("value");
            write_expr(w, value);
        }
        StmtKind::Expr(e) => {
            w.field_str("kind", "ExprStmt");
            w.key("expr");
            write_expr(w, e);
        }
        StmtKind::Return(e) => {
            w.field_str("kind", "Return");
            w.key("value");
            match e {
                Some(v) => write_expr(w, v),
                None => w.null_val(),
            }
        }
        StmtKind::Break => w.field_str("kind", "Break"),
        StmtKind::Continue => w.field_str("kind", "Continue"),
    }
    w.end_object();
}

fn write_contracts(
    w: &mut JsonWriter,
    refinement: Option<&Expr>,
    requires: &[Expr],
    ensures: &[Expr],
) {
    if let Some(e) = refinement {
        w.key("where");
        write_expr(w, e);
    }
    for (name, clauses) in [("requires", requires), ("ensures", ensures)] {
        write_clauses(w, name, clauses);
    }
}
fn write_clauses(w: &mut JsonWriter, name: &str, clauses: &[Expr]) {
    if !clauses.is_empty() {
        w.key(name);
        w.begin_array();
        for e in clauses {
            write_expr(w, e);
        }
        w.end_array();
    }
}

fn write_expr(w: &mut JsonWriter, e: &Expr) {
    w.begin_object();
    match &e.kind {
        ExprKind::Literal(lit) => {
            w.field_str("kind", "Literal");
            w.key("value");
            write_literal(w, lit);
        }
        ExprKind::Unit => w.field_str("kind", "Unit"),
        ExprKind::Ident(id) => {
            w.field_str("kind", "Ident");
            w.field_str("name", &id.name);
        }
        ExprKind::EnumVariantPath {
            enum_name,
            variant,
            type_args,
        } => {
            w.field_str("kind", "EnumVariantPath");
            w.key("type_args");
            w.begin_array();
            for ty in type_args {
                write_base_type(w, ty);
            }
            w.end_array();
            w.field_str("enum", &enum_name.name);
            w.field_str("variant", &variant.name);
        }
        ExprKind::ArrayRepeat { value, len } => {
            w.field_str("kind", "ArrayRepeat");
            w.key("value");
            write_expr(w, value);
            match len {
                crate::ArrayLen::Literal(n) => w.field_u64("len", *n),
                crate::ArrayLen::Named(id) => w.field_str("len", &id.name),
                crate::ArrayLen::Associated { base, member } => {
                    w.field_str("len", &format!("{}::{}", base.name, member.name));
                }
            }
        }
        ExprKind::ArrayLit(elems) => {
            w.field_str("kind", "ArrayLit");
            w.key("elems");
            w.begin_array();
            for el in elems {
                write_expr(w, el);
            }
            w.end_array();
        }
        ExprKind::StructLit {
            name,
            fields,
            type_args,
        } => {
            w.field_str("kind", "StructLit");
            w.key("type_args");
            w.begin_array();
            for ty in type_args {
                write_base_type(w, ty);
            }
            w.end_array();
            w.field_str("name", &name.name);
            w.key("fields");
            w.begin_array();
            for f in fields {
                w.begin_object();
                w.field_str("name", &f.name.name);
                w.key("value");
                write_expr(w, &f.value);
                w.end_object();
            }
            w.end_array();
        }
        ExprKind::Unary { op, operand } => {
            w.field_str("kind", "Unary");
            w.field_str("op", op.as_str());
            w.key("operand");
            write_expr(w, operand);
        }
        ExprKind::Sink(inner) => {
            w.field_str("kind", "Sink");
            w.key("place");
            write_expr(w, inner);
        }
        ExprKind::Binary { op, lhs, rhs } => {
            w.field_str("kind", "Binary");
            w.field_str("op", op.as_str());
            w.key("lhs");
            write_expr(w, lhs);
            w.key("rhs");
            write_expr(w, rhs);
        }
        ExprKind::Call {
            callee,
            args,
            type_args,
        } => {
            w.field_str("kind", "Call");
            w.key("type_args");
            w.begin_array();
            for ty in type_args {
                write_base_type(w, ty);
            }
            w.end_array();
            w.key("callee");
            write_expr(w, callee);
            w.key("args");
            w.begin_array();
            for a in args {
                write_call_arg(w, a);
            }
            w.end_array();
        }
        ExprKind::Field {
            base,
            field,
            inout_receiver,
        } => {
            if *inout_receiver {
                w.field_bool("inout_receiver", true);
            }
            w.field_str("kind", "Field");
            w.key("base");
            write_expr(w, base);
            w.field_str("field", &field.name);
        }
        ExprKind::Index { base, index } => {
            w.field_str("kind", "Index");
            w.key("base");
            write_expr(w, base);
            w.key("index");
            write_expr(w, index);
        }
        ExprKind::Slice { base, start, end } => {
            w.field_str("kind", "Slice");
            w.key("base");
            write_expr(w, base);
            w.key("start");
            match start {
                Some(s) => write_expr(w, s),
                None => w.null_val(),
            }
            w.key("end");
            match end {
                Some(en) => write_expr(w, en),
                None => w.null_val(),
            }
        }
        ExprKind::Forall {
            binder,
            start,
            end,
            body,
        } => {
            w.field_str("kind", "Forall");
            w.field_str("binder", &binder.name);
            for (name, val) in [("start", start), ("end", end), ("body", body)] {
                w.key(name);
                write_expr(w, val);
            }
        }
        ExprKind::Old(inner) => {
            w.field_str("kind", "Old");
            w.key("expr");
            write_expr(w, inner);
        }
        ExprKind::Try(inner) => {
            w.field_str("kind", "Try");
            w.key("expr");
            write_expr(w, inner);
        }
        ExprKind::Cast { expr, target } => {
            w.field_str("kind", "Cast");
            w.key("expr");
            write_expr(w, expr);
            w.field_str("target", target.as_str());
        }
        ExprKind::Block(b) => {
            w.field_str("kind", "BlockExpr");
            w.key("block");
            write_block(w, b);
        }
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            w.field_str("kind", "If");
            w.key("cond");
            write_expr(w, cond);
            w.key("then");
            write_block(w, then_block);
            w.key("else");
            match else_branch {
                Some(ElseBranch::If(e)) => write_expr(w, e),
                Some(ElseBranch::Block(b)) => write_block(w, b),
                None => w.null_val(),
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            w.field_str("kind", "Match");
            w.key("scrutinee");
            write_expr(w, scrutinee);
            w.key("arms");
            w.begin_array();
            for arm in arms {
                w.begin_object();
                w.key("pattern");
                write_pattern(w, &arm.pattern);
                w.key("body");
                write_expr(w, &arm.body);
                w.end_object();
            }
            w.end_array();
        }
        ExprKind::While {
            decreases,
            cond,
            invariants,
            body,
        } => {
            w.field_str("kind", "While");
            if let Some(m) = decreases {
                w.key("decreases");
                write_expr(w, m);
            }
            write_clauses(w, "invariants", invariants);
            w.key("cond");
            write_expr(w, cond);
            w.key("body");
            write_block(w, body);
        }
        ExprKind::Loop { body } => {
            w.field_str("kind", "Loop");
            w.key("body");
            write_block(w, body);
        }
        ExprKind::ForRange {
            invariants,
            binding,
            start,
            end,
            body,
        } => {
            w.field_str("kind", "ForRange");
            write_clauses(w, "invariants", invariants);
            w.field_str("binding", &binding.name);
            w.key("start");
            write_expr(w, start);
            w.key("end");
            write_expr(w, end);
            w.key("body");
            write_block(w, body);
        }
    }
    w.end_object();
}

fn write_call_arg(w: &mut JsonWriter, a: &CallArg) {
    w.begin_object();
    w.field_bool("inout", a.is_inout);
    w.key("expr");
    write_expr(w, &a.expr);
    w.end_object();
}

fn write_pattern(w: &mut JsonWriter, p: &Pattern) {
    w.begin_object();
    match &p.kind {
        PatternKind::Wildcard => w.field_str("kind", "Wildcard"),
        PatternKind::Literal(lit) => {
            w.field_str("kind", "Literal");
            w.key("value");
            write_literal(w, lit);
        }
        PatternKind::Ident(id) => {
            w.field_str("kind", "Ident");
            w.field_str("name", &id.name);
        }
        PatternKind::EnumVariant {
            enum_name,
            variant,
            args,
        } => {
            w.field_str("kind", "EnumVariant");
            w.field_str("enum", &enum_name.name);
            w.field_str("variant", &variant.name);
            w.key("args");
            w.begin_array();
            for a in args {
                write_pattern(w, a);
            }
            w.end_array();
        }
        PatternKind::Struct { name, fields } => {
            w.field_str("kind", "Struct");
            w.field_str("name", &name.name);
            w.key("fields");
            w.begin_array();
            for f in fields {
                w.begin_object();
                w.field_str("name", &f.name.name);
                w.key("pattern");
                match &f.pattern {
                    Some(pat) => write_pattern(w, pat),
                    None => w.null_val(),
                }
                w.end_object();
            }
            w.end_array();
        }
    }
    w.end_object();
}

fn write_literal(w: &mut JsonWriter, lit: &Literal) {
    w.begin_object();
    match lit {
        Literal::Int {
            value,
            negative,
            suffix,
        } => {
            w.field_str("kind", "Int");
            w.key("value");
            w.u128_val(*value);
            w.field_bool("negative", *negative);
            w.field_opt_str("suffix", suffix.map(crate::IntPrim::as_str));
        }
        Literal::Bool(b) => {
            w.field_str("kind", "Bool");
            w.field_bool("value", *b);
        }
        Literal::Byte(b) => {
            w.field_str("kind", "Byte");
            w.field_u64("value", u64::from(*b));
        }
        Literal::StaticStr(bytes) | Literal::ByteStr(bytes) => {
            w.field_str("kind", "ByteStr");
            w.key("bytes");
            w.begin_array();
            for &b in bytes {
                w.u64_val(u64::from(b));
            }
            w.end_array();
        }
    }
    w.end_object();
}

pub fn expression_to_json(expr: &Expr) -> String {
    let mut w = JsonWriter::new();
    write_expr(&mut w, expr);
    w.finish()
}

#[cfg(test)]
mod tests {
    use silex_diag::{FileId, Span};

    use crate::{Ident, Module, NodeId, to_json};

    #[test]
    fn empty_module_serializes_deterministically() {
        let span = Span::new(FileId(0), 0, 11);
        let m = Module {
            id: NodeId(0),
            path: vec![Ident {
                name: "demo".to_string(),
                span,
            }],
            imports: Vec::new(),
            items: Vec::new(),
            span,
        };
        let out = to_json(&m);
        assert_eq!(
            out,
            r#"{"schema_version":1,"kind":"Module","id":0,"path":["demo"],"imports":[],"items":[]}"#
        );
    }
}
