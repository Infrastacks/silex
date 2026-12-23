#![forbid(unsafe_code)]
//! Silex v0.1 strict UTF-8 lexer and LL(1)/Pratt canonical parser (Milestone 1).

pub mod lexer;
pub mod parser;

use silex_ast::Module;
use silex_diag::{DiagBag, FileId};

/// Parse a Silex source string into a canonical [`Module`] AST.
///
/// Collects all lex and parse diagnostics into `diags` using error recovery.
/// Returns `None` if any error diagnostic was emitted.
pub fn parse_module(file: FileId, source: &str, diags: &mut DiagBag) -> Option<Module> {
    let tokens = lexer::lex(file, source, diags);
    parser::parse_tokens(tokens, diags)
}

pub use silex_ast::depth::MAX_AST_DEPTH;
pub const MAX_PARSE_DEPTH: usize = 128;
