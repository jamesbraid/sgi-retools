"""Compare two register tables (see regtable). Neither side is taken to be right.

Registers pair by address space and offset, fields by bit position. A value one side does not state
("unknown", absent) is never a disagreement.
"""
import re

KINDS = ("a-only", "b-only", "offset", "width", "access", "reset", "side-effect",
         "field-layout", "field-a-only", "field-b-only")


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def size_of(reg):
    size = max(1, reg["width"] // 8) if reg.get("width") else 1
    if reg.get("count", 1) > 1 and reg.get("stride"):
        size = min(size, reg["stride"])
    return size


def instances(reg):
    for i in range(reg.get("count", 1)):
        yield reg["offset"] + i * (reg.get("stride") or 0)


def registers(table):
    return [r for r in table["rows"] if r["kind"] == "register"]


def fields_of(table):
    out = {}
    for r in table["rows"]:
        if r["kind"] == "field":
            out.setdefault(r["name"].rsplit(".", 1)[0], []).append(r)
    return out


def side(row, value):
    return {"at": row["at"], "name": row["name"], "value": value}


def compare(a, b):
    """Findings as dicts: kind, offset, a, b (either side None when only one side has the item)."""
    out = []

    def add(kind, offset, left, right, **more):
        out.append(dict(kind=kind, offset=offset, a=left, b=right, **more))

    a_regs, b_regs = registers(a), registers(b)
    a_at, a_name, spans = {}, {}, []
    for r in a_regs:
        for off in instances(r):
            a_at.setdefault((r.get("space"), off), []).append(r)
            spans.append((r.get("space"), off, off + size_of(r), r))
        a_name.setdefault(norm(r["name"]), r)
    seen = set()            # ids of a registers that b accounts for
    pairs = []              # (a registers, b row)
    b_starts = {(r.get("space"), off) for r in b_regs for off in instances(r)}
    for reg in b_regs:
        space = reg.get("space")
        for off in instances(reg):
            if reg.get("end") is not None:
                inside = [r for s, lo, _, r in spans if s == space and off <= lo <= reg["end"]]
                seen.update(id(r) for r in inside)
                if not inside:
                    add("b-only", off, None, side(reg, "block to %#x" % reg["end"]))
                continue
            here = a_at.get((space, off))
            if here:
                seen.update(id(r) for r in here)
                pairs.append((here, reg, off))
                continue
            holder = next(((lo, r) for s, lo, hi, r in spans if s == space and lo < off < hi), None)
            if holder:
                lo, r = holder
                seen.add(id(r))
                if (space, lo) not in b_starts:     # otherwise b lists the register's other half
                    add("offset", off, side(r, "%#x" % lo), side(reg, "%#x" % off), why="inside a wider register")
                continue
            # A short name such as "status" recurs across blocks, so it says nothing about the offset.
            named = a_name.get(norm(reg["name"]))
            if named is not None and named.get("space") == space and len(norm(reg["name"])) >= 8:
                seen.add(id(named))
                add("offset", off, side(named, "%#x" % named["offset"]), side(reg, "%#x" % off), why="same name")
                continue
            add("b-only", off, None, side(reg, None))
    for r in a_regs:
        if id(r) not in seen:
            add("a-only", r["offset"], side(r, None), None)

    out = collapse(out)
    a_fields, b_fields = fields_of(a), fields_of(b)
    for here, reg, off in pairs:
        widths = reg.get("widths") or ([reg["width"]] if reg.get("width") else [])
        halves = any((reg.get("space"), o) in b_starts for o in range(off + 1, off + size_of(here[0])))
        if widths and not halves and not any(r["width"] in widths for r in here):
            # pages often give the bits a register keeps, not the access width
            why = {"why": "page is narrower"} if max(widths) < max(r["width"] for r in here) else {}
            add("width", off, side(here[0], here[0]["width"]), side(reg, widths if len(widths) > 1 else widths[0]), **why)
        access = reg.get("access")
        mine = {r["access"] for r in here}
        if access and "unknown" not in mine:
            both = "rw" if "rw" in mine or mine >= {"r", "w"} else mine.pop()
            if both != access:
                # a census of shipped code sees only the directions the code used
                why = {"why": "a records one direction of b's two"} if access == "rw" else {}
                add("access", off, side(here[0], both), side(reg, access), **why)
        resets = [r["reset"] & ((1 << r["width"]) - 1) for r in here if isinstance(r.get("reset"), int)]
        if isinstance(reg.get("reset"), int) and resets:
            want = reg["reset"] & ((1 << here[0]["width"]) - 1)
            if want not in resets:
                add("reset", off, side(here[0], "%#x" % resets[0]), side(reg, "%#x" % reg["reset"]))
        for effect in ("w1c", "cor"):
            if reg.get(effect) and not any(r.get(effect) for r in here):
                add("side-effect", off, side(here[0], None), side(reg, effect))
    extra = []

    def add_field(kind, offset, left, right):
        extra.append(dict(kind=kind, offset=offset, a=left, b=right))

    done = set()
    for here, reg, off in pairs:
        theirs = b_fields.get(reg["name"])
        mine = [f for r in here for f in a_fields.get(r["name"], [])]
        if not theirs or reg["name"] in done:
            continue
        done.add(reg["name"])
        compare_fields(add_field, off, here[0], reg, mine, theirs)
    return out + extra


def collapse(findings):
    """One b-only finding per b row, with how many offsets it covers."""
    first, out = {}, []
    for f in findings:
        if f["kind"] == "b-only":
            key = (f["b"]["at"], f["b"]["name"])
            if key in first:
                first[key]["count"] += 1
                continue
            first[key] = f
            f["count"] = 1
        out.append(f)
    return out


def bits(f):
    return "%d" % f["hi"] if f["hi"] == f["lo"] else "%d:%d" % (f["hi"], f["lo"])


def compare_fields(add, off, areg, breg, mine, theirs):
    if not mine:
        add("field-b-only", off, side(areg, "no fields"), side(breg, ", ".join(bits(f) for f in theirs)))
        return
    exact = {(f["hi"], f["lo"]) for f in mine}
    for f in theirs:
        if (f["hi"], f["lo"]) in exact:
            continue
        over = [m for m in mine if m["lo"] <= f["hi"] and f["lo"] <= m["hi"]]
        if over and all(f["lo"] <= m["lo"] and m["hi"] <= f["hi"] for m in over):
            continue            # one side splits a range the other names once
        if over:
            add("field-layout", off, side(over[0], " ".join(bits(m) for m in over)), side(f, bits(f)))
        else:
            add("field-b-only", off, None, side(f, bits(f)))
    for m in mine:
        if not any(m["lo"] <= f["hi"] and f["lo"] <= m["hi"] for f in theirs):
            add("field-a-only", off, side(m, bits(m)), None)
