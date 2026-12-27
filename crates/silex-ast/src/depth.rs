//! Check recursive edges before cloning, comparing or serializing an AST.
use super::{
    ArrayLen, AssocBinding, BaseType, BaseTypeKind, Block, CallArg, ConstDecl, ElseBranch,
    EnumDecl, EnumVariant, ExportFnDecl, Expr, ExprKind, ExternBlock, ExternFnDecl, FnDecl,
    GenericParam, Ident, ImplDecl, ImportDecl, MatchArm, Module, Param, Pattern, PatternKind,
    SpacedType, Stmt, StmtKind, StructDecl, StructField, StructFieldInit, StructFieldPattern,
    TestDecl, TopItem, TraitAssocType, TraitBound, TraitConst, TraitDecl, TraitMethodSig,
    TypeAlias,
};
pub const MAX_AST_DEPTH: usize = 128;
pub trait Bounded {
    fn within(&self, remaining: usize) -> bool;
    fn bounded(&self) -> bool {
        self.within(MAX_AST_DEPTH + 1)
    }
}
impl<T: Bounded> Bounded for Vec<T> {
    fn within(&self, n: usize) -> bool {
        self.iter().all(|x| x.within(n))
    }
}
impl<T: Bounded> Bounded for Option<T> {
    fn within(&self, n: usize) -> bool {
        self.as_ref().is_none_or(|x| x.within(n))
    }
}
impl<T: Bounded> Bounded for Box<T> {
    fn within(&self, n: usize) -> bool {
        (**self).within(n)
    }
}
macro_rules! cost {
    (Expr) => {
        1
    };
    (BaseType) => {
        1
    };
    (Pattern) => {
        1
    };
    ($other:ident) => {
        0
    };
}
macro_rules! nodes {
 ($($ty:ident($($field:ident),*);)*) => {$(
 impl Bounded for $ty {fn within(&self,n:usize)->bool{n.checked_sub(cost!($ty)).is_some() $(&& self.$field.within(n-cost!($ty)))*}}
 )*};
}
nodes! {
 Ident(); GenericParam(bounds); TraitBound(reference,equalities); TraitAssocType(bounds); TraitDecl(name,type_params,consts,assoc_types,methods); TraitConst(name,ty); TraitMethodSig(name,type_params,params,ret,return_refinement,requires,ensures,body); AssocBinding(name,ty); ImplDecl(type_params,trait_ref,target,consts,assoc_types,methods); Module(path,imports,items); ImportDecl(path,names);
 StructDecl(name,type_params,constraint,fields); StructField(name,ty); EnumDecl(name,type_params,variants);
 EnumVariant(name,fields); TypeAlias(name,type_params,target,refinement); ConstDecl(name,ty,value);
 FnDecl(name,type_params,params,ret,return_refinement,requires,ensures,decreases,body); ExportFnDecl(name,params,ret,return_refinement,requires,ensures,decreases,body);
 TestDecl(params,body); ExternBlock(fns); ExternFnDecl(name,params,ret,return_refinement,requires,ensures); Param(name,ty);
 SpacedType(base); BaseType(kind); Block(stmts,tail); Stmt(kind); Expr(kind);
 StructFieldInit(name,value); MatchArm(pattern,body); CallArg(expr); Pattern(kind);
 StructFieldPattern(name,pattern);
}
macro_rules! variants {
 ($ty:ident { $($pat:pat => [$($field:ident),*]),* $(,)? }) => {
 impl Bounded for $ty {fn within(&self,n:usize)->bool{use $ty::*;match self{$($pat=>true $(&& $field.within(n))*,)*}}}
 };
}
variants!(TopItem{Trait(x)=>[x],Impl(x)=>[x],
 Struct(x)=>[x],Enum(x)=>[x],TypeAlias(x)=>[x],Const(x)=>[x],Fn(x)=>[x],
 ExportFn(x)=>[x],Test(x)=>[x],ExternBlock(x)=>[x],
});
variants!(ArrayLen{Literal(_)=>[],Named(x)=>[x],Associated{base,member}=>[base,member]});
variants!(BaseTypeKind{
 AssocProj{base,member,tail}=>[base,member,tail],
 ConstValue(_)|Arena{..}|Prim(_)|Never|Unit|Cap(_)|ProcHandle(..)|NetHandle(..)|FileHandle(_)|MmapRo(_)|WasiFd(_)|RootCap=>[],
 Array{elem,len}=>[elem,len],Slice(x)|MutSlice(x)=>[x],Named{name,args}=>[name,args],
});
variants!(StmtKind{
 Let{pattern,ty,init}=>[pattern,ty,init],Var{name,ty,init}=>[name,ty,init],
 Assign{target,value}=>[target,value],Expr(x)=>[x],Return(x)=>[x],Break|Continue=>[],
});
variants!(ExprKind{
 Literal(_)|Unit=>[],Ident(x)=>[x],
 EnumVariantPath{type_args,enum_name,variant}=>[type_args,enum_name,variant],
 ArrayRepeat{value,len}=>[value,len],ArrayLit(x)=>[x],
 StructLit{type_args,name,fields}=>[type_args,name,fields],
 Forall{binder,start,end,body}=>[binder,start,end,body],
 Unary{operand,..}|Sink(operand)|Old(operand)|Try(operand)|Cast{expr:operand,..}=>[operand],
 Binary{lhs,rhs,..}=>[lhs,rhs],Call{type_args,callee,args}=>[type_args,callee,args],
 Field{base,field,..}=>[base,field],Index{base,index}=>[base,index],
 Slice{base,start,end}=>[base,start,end],Block(x)=>[x],
 If{cond,then_block,else_branch}=>[cond,then_block,else_branch],
 Match{scrutinee,arms}=>[scrutinee,arms],While{cond,invariants,decreases,body}=>[cond,invariants,decreases,body],
 Loop{body}=>[body],ForRange{binding,start,end,invariants,body}=>[binding,start,end,invariants,body],
});
variants!(ElseBranch{If(x)=>[x],Block(x)=>[x]});
variants!(PatternKind{
 Wildcard|Literal(_)=>[],Ident(x)=>[x],EnumVariant{enum_name,variant,args}=>[enum_name,variant,args],
 Struct{name,fields}=>[name,fields],
});
