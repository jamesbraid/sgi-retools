"""C header per unit, a self-test program and the forwarding header.

The header names follow one rule:

  <BLOCK>_<REG>_OFFSET | <BLOCK>_<REG>_COUNT | _STRIDE      registers
  <BLOCK>_<REG>_<FIELD>_SHIFT | _MASK | _INPLACE            fields of a register
  <PREFIX>_<WORD>_WIDTH, <PREFIX>_<WORD>_<FIELD>_SHIFT ...  non-register words
  <FIELD macro>_<LABEL>                                     a field's own enum values
  <PREFIX>_<ENUM>_<LABEL>                                   shared enum values
  <CONST PREFIX>_<NAME>                                     constants

`[c] offset_macro = "bare"` drops the _OFFSET suffix. A hand-written
devices/<unit>/helpers.h (old layout: defs/<unit>_helpers.h), when present, is included at the end.
"""
import os

from .genutil import COMMENT_WIDTH, GenError, banner, cblock, field_macro, lit, wrap_comment
from .model import block_of, eff_from, mask

CLEAN_WIDTH = 90


def define(name, val, comment="", clean=False):
    """One #define line (several for a comment that does not fit beside it). The clean form has no comment
    and wraps a line over CLEAN_WIDTH."""
    line = "#define %-44s %s" % (name, val)
    if not clean:
        if len(line + comment) <= COMMENT_WIDTH:
            return line + comment
        if len(line) > COMMENT_WIDTH:       # drop the alignment padding when that is what overflows
            line = "#define %s %s" % (name, val)
        if not comment:
            return line
        return "\n".join(wrap_comment(comment.strip()[3:-3].strip()) + [line])
    if len(line) <= CLEAN_WIDTH:
        return line
    line = "#define %s \\\n    %s" % (name, val)
    if len(line.splitlines()[1]) > CLEAN_WIDTH and " << " in val:      # the in-place mask: break at the shift
        left, right = val.split(" << ", 1)
        line = "#define %s \\\n    %s \\\n        << %s" % (name, left, right)
    return line


def gen_c(u, src, helpers_include=None, clean=None):
    """Return (text, names) where names maps every object-like macro to its value.
    `clean` is the banner line of the c-clean export: the same macros with no prose, grades or
    helpers."""
    P = u["prefix"]
    CP = u["c"].get("const_prefix", P)
    names, out = {}, []

    def d(name, val, intval, grade=None, extra=""):
        if name in names:
            raise GenError("%s: C macro %s is defined twice%s" % (u["unit"], name, extra))
        names[name] = intval
        c = " /* %s%s */" % (grade, extra) if grade else (" /* %s */" % extra if extra else "")
        out.append(define(name, val, c, bool(clean)))

    if clean:
        out.append(clean)
    else:
        out += wrap_comment(banner(src, "", "").strip())
        out += wrap_comment(u.get("title") or u["unit"])
    guard = "%s_%s_H" % (P, "CLEAN" if clean else "GEN")
    out.append("#ifndef %s\n#define %s\n" % (guard, guard))
    out.append("#include <stdint.h>\n")

    def emit_fields(kind, owner, node, wide):
        for fn, f in node["fields"].items():
            hi, lo = f["bits"]
            m = field_macro(u, kind, owner, fn)
            fm = mask(hi - lo + 1)
            d(m + "_SHIFT", str(lo), lo, f["grade"])
            d(m + "_MASK", lit(fm, wide), fm)
            d(m + "_INPLACE", "(%s_MASK << %s_SHIFT)" % (m, m), fm << lo)
            for lab, ev in (f.get("enums") or {}).items():
                d("%s_%s" % (m, lab.upper()), str(ev["value"]), ev["value"], ev["grade"])

    for en, e in u["enums"].items():
        out.append("")
        if not clean:
            out += wrap_comment("enum %s%s" % (en, ": " + e["doc"] if e.get("doc") else ""))
        for lab, ev in e["values"].items():
            d("%s_%s_%s" % (P, en.upper(), lab.upper()), str(ev["value"]), ev["value"], ev["grade"])
    for n, r in u["registers"].items():
        out.append("")
        if clean:
            out.append("/* %s */" % n)
        else:
            if r.get("doc"):
                out.append(cblock(r["doc"]).rstrip())
            c = eff_from(u, r)
            sp = ", space %s" % r["space"] if r["space"] else ""
            if "read_effect" in r:
                sp += ", read effect %s" % r["read_effect"]
            out += wrap_comment("%s: %s%d%s, reset %s%s" % (n, r["access"], r["width"], sp,
                                                            "unknown" if r["reset"] == "unknown" else hex(r["reset"]),
                                                            "; " + c if c else ""))
        base = "%s_%s" % (block_of(u), n.upper())
        bare = u["c"]["offset_macro"] == "bare"
        d(base if bare else base + "_OFFSET", "0x%06x" % r["offset"] if bare else lit(r["offset"]), r["offset"], r["grade"])
        if r["count"] > 1:
            d(base + "_COUNT", str(r["count"]), r["count"])
            d(base + "_STRIDE", str(r["stride"]), r["stride"])
        emit_fields("register", n, r, r["width"] == 64)
    for n, w in u["words"].items():
        out.append("")
        if clean:
            out.append("/* %s */" % n)
        else:
            if w.get("doc"):
                out.append(cblock(w["doc"]).rstrip())
            c = eff_from(u, w)
            out += wrap_comment("word %s: %d bits%s" % (n, w["width"], "; " + c if c else ""))
        d("%s_%s_WIDTH" % (P, n), str(w["width"]), w["width"], w["grade"])
        emit_fields("word", n, w, w["width"] == 64)
    if u["constants"]:
        out.append("")
    for n, k in u["constants"].items():
        macro = k.get("macro") or "%s_%s" % (CP, n)      # `macro` names the C macro in full when the prefix rule does not fit
        if k.get("count", 1) > 1:
            name = "%s(i)" % macro
            if name in names:
                raise GenError("%s: C macro %s is defined twice" % (u["unit"], name))
            out.append(define(name, "(%s + (i) * %d)" % (lit(k["value"]), k.get("stride", 1)), " /* %s */" % k["grade"], bool(clean)))
            names[name] = None
            d("%s_COUNT" % macro, str(k["count"]), k["count"])
        else:
            d(macro, lit(k["value"]), k["value"], k["grade"])
    if helpers_include and not clean:
        out.append("\n/* hand-written helper macros */")
        out.append('#include "%s"' % helpers_include)
    out.append("\n#endif /* %s */\n" % guard)
    return "\n".join(out), {k: v for k, v in names.items() if v is not None}


def helpers_rel(unit_name, helpers_path=None, c_path=None):
    """Path from the generated header (gen/c/<unit>.h) to the unit's hand-written helpers
    (defs/<unit>_helpers.h); the paths default to the old layout's."""
    helpers_path = helpers_path or "defs/%s_helpers.h" % unit_name
    c_path = c_path or "gen/c/%s.h" % unit_name
    return rel_include(c_path, helpers_path)


def gen_c_test(u, hdr):
    """A C program that decodes every vector with the generated macros."""
    out = ["/* generated self-test: every vector decodes with the generated macros */",
           '#include <stdio.h>\n#include "%s"\n' % hdr,
           "static int fails;",
           "#define CK(v, sh, mk, want, what) do { unsigned long long g = ((unsigned long long)(v) >> (sh)) & (mk); \\",
           "  if (g != (unsigned long long)(want)) { printf(\"FAIL %s: got %llu want %llu\\n\", what, g, (unsigned long long)(want)); fails++; } } while (0)",
           "int main(void)\n{"]
    n = 0
    for sect, kind in (("registers", "register"), ("words", "word")):
        for name, node in u[sect].items():
            for t in node["tests"]:
                if t["kind"] != "vector":
                    continue
                for fn, want in t["expect"].items():
                    m = field_macro(u, kind, name, fn)
                    out.append("    CK(%s, %s_SHIFT, %s_MASK, %d, \"%s.%s @0x%x\");"
                               % (lit(t["value"], node["width"] == 64), m, m, want, name, fn, t["value"]))
                    n += 1
    out.append("    printf(\"%s: %d C field checks, %%d failed\\n\", fails);\n    return fails != 0;\n}\n" % (u["unit"], n))
    return "\n".join(out)


def gen_forwarding(u, src, c_rel_from_legacy):
    """The header left at an old path: it includes the generated one and
    defines the old names that differ from the naming rule. Each alias value
    is a C expression over the new names."""
    c = u["c"]
    guard = c.get("legacy_guard") or "%s_FWD_H" % u["prefix"]
    out = wrap_comment(banner(src, "", "").strip())
    out += wrap_comment("Transition header: include %s instead. It keeps the names this header had before the "
                        "definitions moved to generated headers." % c_rel_from_legacy)
    out += ["#ifndef %s\n#define %s\n" % (guard, guard),
            '#include "%s"' % c_rel_from_legacy]
    if c["aliases"]:
        out.append("")
        for old, expr in sorted(c["aliases"].items()):
            out.append("#define %-44s %s" % (old, expr))
    out.append("\n#endif /* %s */\n" % guard)
    return "\n".join(out)


def rel_include(from_file, to_file):
    return os.path.relpath(to_file, os.path.dirname(from_file) or ".")
