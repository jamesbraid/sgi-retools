//! What a translated unit declares: the routine it defines and everything it calls.

use std::collections::HashMap;

use anyhow::{Context, Result};
use quote::ToTokens;

use crate::emu::{Abi, Signature};

pub struct Unit {
    pub name: String,
    pub signature: Signature,
    /// Which parameters are pointers.
    pub pointers: Vec<bool>,
    /// Which parameters are signed integers narrower than a word.
    pub signed: Vec<bool>,
    pub externs: HashMap<String, Signature>,
    /// The routine's parameter and result types as Rust compares them, and those it declares callees with.
    /// Variadic declarations are left out: they link by symbol.
    pub defined: String,
    pub declared: HashMap<String, String>,
    /// Globals declared by name, which have no address to link to.
    pub statics: Vec<String>,
}

fn mask(ty: &syn::Type, aliases: &HashMap<String, syn::Type>, abi: Abi) -> u64 {
    // pointers and longs are as wide as the registers of the ABI
    let word = if abi == Abi::N64 { u64::MAX } else { u32::MAX.into() };
    let syn::Type::Path(path) = ty else { return word };
    let name = path.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default();
    match name.as_str() {
        "c_char" | "c_schar" | "c_uchar" | "i8" | "u8" | "bool" => 0xff,
        "c_short" | "c_ushort" | "i16" | "u16" => 0xffff,
        "c_longlong" | "c_ulonglong" | "i64" | "u64" | "f64" | "c_double" => u64::MAX,
        "c_long" | "c_ulong" | "isize" | "usize" | "intptr_t" | "uintptr_t" => word,
        "c_int" | "c_uint" | "i32" | "u32" => u32::MAX.into(),
        _ => aliases.get(&name).map_or(word, |t| mask(t, aliases, abi)),
    }
}

fn signature(sig: &syn::Signature, aliases: &HashMap<String, syn::Type>, abi: Abi) -> Signature {
    let params = sig.inputs.iter().filter_map(|a| match a {
        syn::FnArg::Typed(t) => Some(mask(&t.ty, aliases, abi)),
        syn::FnArg::Receiver(_) => None,
    });
    let (result, signed_result) = match &sig.output {
        syn::ReturnType::Default => (0, false),
        syn::ReturnType::Type(_, t) => (mask(t, aliases, abi), matches!(spelled(t, aliases, abi).as_str(), "i8" | "i16")),
    };
    let pointer = matches!(&sig.output, syn::ReturnType::Type(_, t) if spelled(t, aliases, abi).starts_with('*'));
    Signature { params: params.collect(), result, pointer, signed_result }
}

/// A type with the unit's aliases expanded and C's names for the integers replaced.
fn spelled(ty: &syn::Type, aliases: &HashMap<String, syn::Type>, abi: Abi) -> String {
    match ty {
        syn::Type::Ptr(p) => format!("*{}{}", if p.mutability.is_some() { "mut " } else { "const " }, spelled(&p.elem, aliases, abi)),
        syn::Type::Path(p) => {
            let Some(last) = p.path.segments.last() else { return String::new() };
            let name = last.ident.to_string();
            match name.as_str() {
                "c_char" | "c_schar" => "i8",
                "c_uchar" => "u8",
                "c_short" => "i16",
                "c_ushort" => "u16",
                "c_int" => "i32",
                "c_uint" => "u32",
                "c_long" => if abi == Abi::N64 { "i64" } else { "i32" },
                "c_ulong" => if abi == Abi::N64 { "u64" } else { "u32" },
                "c_longlong" => "i64",
                "c_ulonglong" => "u64",
                _ => match aliases.get(&name) {
                    Some(t) => return spelled(t, aliases, abi),
                    None => return last.to_token_stream().to_string(),
                },
            }
            .to_owned()
        }
        other => other.to_token_stream().to_string(),
    }
}

fn types(sig: &syn::Signature, aliases: &HashMap<String, syn::Type>, abi: Abi) -> String {
    let params: Vec<String> = sig
        .inputs
        .iter()
        .filter_map(|a| match a {
            syn::FnArg::Typed(t) => Some(spelled(&t.ty, aliases, abi)),
            syn::FnArg::Receiver(_) => None,
        })
        .collect();
    let result = match &sig.output {
        syn::ReturnType::Default => String::new(),
        syn::ReturnType::Type(_, t) => spelled(t, aliases, abi),
    };
    format!("({}) {result}", params.join(", "))
}

/// The callees each unit declares unlike their definitions. Such a unit checks alone but does not link.
pub fn disagreements<'a>(units: &[&'a Unit]) -> Vec<Option<&'a str>> {
    let defined: HashMap<&str, &str> = units.iter().map(|u| (u.name.as_str(), u.defined.as_str())).collect();
    units
        .iter()
        .map(|u| {
            let mut wrong: Vec<&str> =
                u.declared.iter().filter(|(n, t)| defined.get(n.as_str()).is_some_and(|d| d != t)).map(|(n, _)| n.as_str()).collect();
            wrong.sort();
            wrong.first().copied()
        })
        .collect()
}

/// A register Ghidra shows a call leaving (`extraout_a2`) that reaches a store, a device access or the result. The
/// unit starts it at zero, so what the original does with it is lost; passed on as an argument it is junk both ways.
pub fn left_by_call(text: &str) -> Option<String> {
    use std::collections::HashMap;
    use syn::visit::Visit;
    #[derive(Default)]
    struct Names(Vec<String>);
    impl Visit<'_> for Names {
        fn visit_expr_path(&mut self, p: &syn::ExprPath) {
            if let Some(id) = p.path.get_ident() {
                self.0.push(id.to_string());
            }
        }
        // what a routine returns is its own, whatever it was handed
        fn visit_expr_call(&mut self, c: &syn::ExprCall) {
            self.visit_expr(&c.func);
            let last = |e: &syn::Expr| match e {
                syn::Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                _ => None,
            };
            if last(&c.func).is_some_and(|n| n.ends_with("_volatile") || n == "transmute") {
                c.args.iter().for_each(|a| self.visit_expr(a));
            }
        }
    }
    // a local holds a call's leftover from where it is copied until it is given something else; loops are not
    // followed, and each arm of a branch starts from what held before it
    #[derive(Default)]
    struct Flow {
        tainted: HashMap<String, String>,
        found: Option<String>,
    }
    impl Flow {
        fn source(&self, e: &syn::Expr) -> Option<String> {
            let mut n = Names::default();
            n.visit_expr(e);
            n.0.into_iter().find_map(|n| if n.starts_with("extraout_") { Some(n) } else { self.tainted.get(&n).cloned() })
        }
        fn sink(&mut self, e: &syn::Expr) {
            self.found = self.found.take().or_else(|| self.source(e));
        }
        fn assign(&mut self, to: String, from: &syn::Expr) {
            match self.source(from) {
                Some(s) if !to.starts_with("extraout_") => self.tainted.insert(to, s),
                _ => self.tainted.remove(&to),
            };
        }
        /// One arm of a branch, run from what held `before` it, adding what holds after it to `after`.
        fn arm(&mut self, before: &HashMap<String, String>, after: &mut HashMap<String, String>, arm: impl FnOnce(&mut Self)) {
            self.tainted = before.clone();
            arm(self);
            after.extend(std::mem::take(&mut self.tainted));
        }
    }
    impl Visit<'_> for Flow {
        fn visit_local(&mut self, l: &syn::Local) {
            syn::visit::visit_local(self, l);
            let pat = match &l.pat {
                syn::Pat::Type(t) => &*t.pat,
                p => p,
            };
            if let (syn::Pat::Ident(id), Some(init)) = (pat, &l.init) {
                self.assign(id.ident.to_string(), &init.expr);
            }
        }
        fn visit_expr(&mut self, e: &syn::Expr) {
            if self.found.is_some() {
                return;
            }
            match e {
                syn::Expr::Assign(a) => match &*a.left {
                    syn::Expr::Path(p) if p.path.get_ident().is_some() => {
                        self.visit_expr(&a.right);
                        self.assign(p.path.get_ident().unwrap().to_string(), &a.right);
                    }
                    _ => {
                        self.sink(e);
                        syn::visit::visit_expr(self, e);
                    }
                },
                syn::Expr::Return(r) => {
                    if let Some(v) = &r.expr {
                        self.sink(v);
                    }
                    syn::visit::visit_expr(self, e);
                }
                syn::Expr::Call(c) if matches!(&*c.func, syn::Expr::Path(p) if p.path.segments.last().is_some_and(|s| s.ident.to_string().ends_with("_volatile"))) => {
                    self.sink(e);
                    syn::visit::visit_expr(self, e);
                }
                syn::Expr::If(i) => {
                    self.visit_expr(&i.cond);
                    let (before, mut after) = (self.tainted.clone(), HashMap::new());
                    self.arm(&before, &mut after, |f| f.visit_block(&i.then_branch));
                    self.arm(&before, &mut after, |f| i.else_branch.iter().for_each(|(_, e)| f.visit_expr(e)));
                    self.tainted = after;
                }
                syn::Expr::Match(m) => {
                    self.visit_expr(&m.expr);
                    let (before, mut after) = (self.tainted.clone(), HashMap::new());
                    m.arms.iter().for_each(|a| self.arm(&before, &mut after, |f| f.visit_arm(a)));
                    self.tainted = after;
                }
                _ => syn::visit::visit_expr(self, e),
            }
        }
    }
    let file = syn::parse_file(text).ok()?;
    let function = file.items.iter().find_map(|i| match i {
        syn::Item::Fn(f) => Some(f),
        _ => None,
    })?;
    let mut flow = Flow::default();
    flow.visit_block(&function.block);
    // a routine without a result ends in a statement, which is no value
    if let (syn::ReturnType::Type(..), Some(syn::Stmt::Expr(tail, None))) = (&function.sig.output, function.block.stmts.last()) {
        flow.sink(tail);
    }
    flow.found
}

/// `#![feature]` lines and `let ref mut` are all the Rust in a unit that syn needs no help with.
pub fn parse(text: &str, abi: Abi) -> Result<Unit> {
    let file = syn::parse_file(text).context("unit does not parse")?;
    let aliases: HashMap<String, syn::Type> = file
        .items
        .iter()
        .filter_map(|i| match i {
            syn::Item::Type(t) => Some((t.ident.to_string(), (*t.ty).clone())),
            _ => None,
        })
        .collect();
    let mut externs = HashMap::new();
    let mut statics = Vec::new();
    let mut declared = HashMap::new();
    for item in &file.items {
        let syn::Item::ForeignMod(block) = item else { continue };
        for foreign in &block.items {
            match foreign {
                syn::ForeignItem::Fn(f) => {
                    externs.insert(f.sig.ident.to_string(), signature(&f.sig, &aliases, abi));
                    // a bare `fn name();` never called is there for its address, which any signature has
                    let address_only = f.sig.inputs.is_empty()
                        && matches!(f.sig.output, syn::ReturnType::Default)
                        && text.matches(&format!("{}(", f.sig.ident)).count() == 1;
                    if f.sig.variadic.is_none() && !address_only {
                        declared.insert(f.sig.ident.to_string(), types(&f.sig, &aliases, abi));
                    }
                }
                syn::ForeignItem::Static(s) => statics.push(s.ident.to_string()),
                _ => {}
            }
        }
    }
    let routine = file
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Fn(f) if f.attrs.iter().any(|a| { let a = a.to_token_stream().to_string(); a.contains("no_mangle") || a.contains("export_name") }) => Some(f),
            _ => None,
        })
        .context("unit defines no routine")?;
    let pointers = routine.sig.inputs.iter().map(|a| matches!(a, syn::FnArg::Typed(t) if matches!(*t.ty, syn::Type::Ptr(_)))).collect();
    let signed = routine.sig.inputs.iter().filter_map(|a| match a {
        syn::FnArg::Typed(t) => Some(matches!(spelled(&t.ty, &aliases, abi).as_str(), "i8" | "i16")),
        syn::FnArg::Receiver(_) => None,
    });
    let signed = signed.collect();
    Ok(Unit {
        name: routine.sig.ident.to_string(),
        signature: signature(&routine.sig, &aliases, abi),
        pointers,
        signed,
        externs,
        defined: types(&routine.sig, &aliases, abi),
        declared,
        statics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_n64_results_extend_narrow_callee_types() {
        let text = r#"
            type Node = ::core::ffi::c_short;
            extern "C" { fn node() -> Node; fn byte() -> u8; }
            #[no_mangle]
            pub unsafe extern "C" fn caller() {}
        "#;
        let unit = parse(text, Abi::N64).unwrap();
        assert_eq!(unit.externs["node"].synthetic_return(Abi::N64, 0x1234_8001), 0xffff_ffff_ffff_8001);
        assert_eq!(unit.externs["byte"].synthetic_return(Abi::N64, 0xf234_80ff), 0xff);
    }

    #[test]
    fn a_register_a_call_leaves_is_wrong_in_a_store_and_junk_as_an_argument() {
        let unit = |body: &str| format!("extern \"C\" {{ fn f(); fn g(a: i64); }}\n#[no_mangle]\npub unsafe extern \"C\" fn h(p: *mut i64) -> i64 {{\n    let mut extraout_a2: i64 = 0;\n    let mut a2: i64 = 0;\n    f();\n    a2 = extraout_a2;\n    {body}\n}}\n");
        // IP27's 0xc00000001fc04bd0 stores what it was handed after a call that leaves a0-a3 alone
        assert_eq!(left_by_call(&unit("::core::ptr::write_volatile(p, a2 + 1);\n    0")).as_deref(), Some("extraout_a2"));
        assert_eq!(left_by_call(&unit("*p = a2;\n    0")).as_deref(), Some("extraout_a2"));
        assert_eq!(left_by_call(&unit("a2")).as_deref(), Some("extraout_a2"));
        assert_eq!(left_by_call(&unit("g(a2);\n    0")), None);
        // IP27's 0xc00000001fc2a220 stores what a routine returns after handing it the leftovers
        assert_eq!(left_by_call(&unit("*p = g(a2) as i64;\n    0")), None);
        // Octane's 0x9fc02c04 used its a1 as a pointer before a loop copies the leftover in for the next call
        let before = "extern \"C\" { fn g(a: i64); }\n#[no_mangle]\npub unsafe extern \"C\" fn h(mut a1: i64) {\n    let extraout_a1: i64 = 0;\n    let mut p: *mut u8 = a1 as *mut u8;\n    ::core::ptr::read_volatile(p);\n    g(a1);\n    a1 = extraout_a1;\n    a1 = 4;\n    ::core::ptr::write_volatile(p, a1 as u8);\n    while a1 != 0 {\n        g(a1);\n        a1 = extraout_a1;\n    }\n}\n";
        assert_eq!(left_by_call(before), None);
        // IP27's 0xc000000011c01010 gets a length one way and counts it the other, where a3 is still its own
        let arms = |after: &str| format!("extern \"C\" {{ fn f(); }}\n#[no_mangle]\npub unsafe extern \"C\" fn h(p: *mut u8, mut a3: i64, c: bool) {{\n    let extraout_a3: i64 = 0;\n    if c {{\n        f();\n        a3 = extraout_a3;\n    }} else {{\n        ::core::ptr::read_volatile(p.wrapping_offset(a3 as isize));\n    }}\n    {after}\n}}\n");
        assert_eq!(left_by_call(&arms("")), None);
        assert_eq!(left_by_call(&arms("::core::ptr::write_volatile(p, a3 as u8);")).as_deref(), Some("extraout_a3"));
    }

    #[test]
    fn a_callee_declared_unlike_its_definition_is_named() {
        let unit = |text: &str| parse(text, Abi::N64).unwrap();
        let callee = unit("#[no_mangle]\npub unsafe extern \"C\" fn f(a: u8) {}\n");
        let caller = |decl: &str| {
            unit(&format!("type uchar = ::core::ffi::c_uchar;\nextern \"C\" {{ fn f({decl}); }}\n#[no_mangle]\npub unsafe extern \"C\" fn g() {{}}\n"))
        };
        let taking = unit("extern \"C\" { fn f(); }\n#[no_mangle]\npub unsafe extern \"C\" fn g() -> usize { f as usize }\n");
        assert_eq!(disagreements(&[&callee, &taking])[1], None);
        let calling = unit("extern \"C\" { fn f(); }\n#[no_mangle]\npub unsafe extern \"C\" fn g() { f() }\n");
        assert_eq!(disagreements(&[&callee, &calling])[1], Some("f"));
        for (decl, wrong) in [("a: i8", Some("f")), ("a: uchar", None), ("a: u8", None), ("...", None)] {
            assert_eq!(disagreements(&[&callee, &caller(decl)])[1], wrong, "{decl}");
        }
    }

    #[test]
    fn c_long_has_the_selected_abis_width_in_declarations() {
        let definition = "#[no_mangle]\npub unsafe extern \"C\" fn f(p: *mut core::ffi::c_ulong) -> core::ffi::c_long { 0 }";
        for (abi, signed, unsigned, wrong) in [(Abi::N64, "i64", "u64", "i32"), (Abi::O32, "i32", "u32", "i64")] {
            let callee = parse(definition, abi).unwrap();
            let caller = |ret| parse(&format!(
                "extern \"C\" {{ fn f(p: *mut {unsigned}) -> {ret}; }}\n#[no_mangle]\npub unsafe extern \"C\" fn g() {{ f(core::ptr::null_mut()); }}",
            ), abi).unwrap();
            assert_eq!(disagreements(&[&callee, &caller(signed)])[1], None);
            assert_eq!(disagreements(&[&callee, &caller(wrong)])[1], Some("f"));
        }
    }

    #[test]
    fn a_routine_exported_by_name_is_the_routine() {
        let unit = parse("#[export_name = \"main\"]\npub unsafe extern \"C\" fn main() {}\n", Abi::N64);
        assert!(unit.is_ok(), "{:?}", unit.err());
    }
}
