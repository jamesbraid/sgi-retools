"""Report how register maps differ from an hwr2perl table, as stable text."""
import os
import re
import tomllib

from . import hwr2perl, loader, schema
from .model import mask, normalize, unit_size

SECTIONS = ("only in table", "only in repo", "address differs", "field layout differs", "reset differs")
# reported, but not a disagreement: nothing in the repo contradicts the table
NOTES = ("name differs", "repo records no fields", "reset not recorded in repo")


def _read(path):
    with open(path, "rb") as f:
        return tomllib.load(f)


def load_registers(spec):
    """Elements of one registers.toml, given as FILE or FILE@BASE (BASE is added to its offsets)."""
    path, at, base = spec.rpartition("@")
    if not at:
        path, base = spec, "0"
    base = int(base, 0)
    doc = _read(path)
    try:
        parts = os.path.basename(path).split(".")
        if "unit" not in doc and len(parts) == 3:        # registers.<rev>.toml: apply it to registers.toml
            doc = loader.apply_overlay(_read(os.path.join(os.path.dirname(path), parts[0] + ".toml")), doc, path, parts[1])
        return _elements(normalize(doc), base)
    except KeyError as e:
        raise ValueError("%s: cannot load as a register map: %s" % (path, e)) from None


def _elements(u, base):
    prefixes = {u["prefix"].lower(), (u.get("block") or u["prefix"]).lower()}
    out = []
    for name, r in u["registers"].items():
        for i in range(r["count"]):
            n = "%s_%d" % (name, i) if r["count"] > 1 else name
            names = [n] + sorted("%s_%s" % (p, n) for p in prefixes)
            family = []
            if r["count"] > 1:       # tables number elements their own way, so only the address picks one
                names, family = [], [name] + ["%s_%s" % (p, name) for p in prefixes]
            out.append({"label": "%s.%s" % (u["unit"], n), "names": names, "family": family,
                        "address": base + r["offset"] + i * r["stride"], "reg": r, "name": name,
                        "indexed": unit_size(u, r) != r["width"] // 8})
    return out


def _table_side(table, unit, prefix, stripped=None):
    """Match entries for a to_unit result whose names had `stripped` taken off."""
    known = {hwr2perl.short_name(r.name, stripped): r for r in table.registers}
    out = []
    for name, reg in unit["registers"].items():
        src = known[name[:-4] if name.endswith("_dup") else name]
        out.append({"label": src.name, "name": name, "names": [name, hwr2perl.short_name(src.name, prefix)],
                    "address": reg["offset"], "reg": reg, "reset_bits": src.reset_bits})
    return out


def _match(table, repo):
    """(pairs, table left, repo left): by name, then by address. The flag says the names agree."""
    free = dict(enumerate(repo))
    by_name = {}
    for i, e in free.items():
        for n in e["names"]:
            by_name.setdefault(n, []).append(i)
    pairs, rest = [], []
    for t in table:
        found = [i for n in t["names"] for i in by_name.get(n, []) if i in free]
        found.sort(key=lambda i: free[i]["address"] != t["address"])
        if found:
            pairs.append((t, free.pop(found[0]), True))
        else:
            rest.append(t)
    by_address = {}
    for i, e in free.items():
        by_address.setdefault(e["address"], []).append(i)
    left = []
    for t in rest:
        ids = by_address.get(t["address"])
        if ids:
            e = free.pop(ids.pop(0))
            pairs.append((t, e, any(re.sub(r"_\d+$", "", n) in e["family"] for n in t["names"])))
        else:
            left.append(t)
    return sorted(pairs, key=lambda p: (p[0]["address"], p[0]["label"])), left, list(free.values())


def _span(bits):
    return "%d:%d" % tuple(bits)


def _fields(label, table, repo):
    repo = {n: f["bits"] for n, f in repo.items() if not hwr2perl.RESERVED.match(n)}
    table = {n: f["bits"] for n, f in table.items()}
    for n in sorted(table):
        same = [o for o, b in repo.items() if b == table[n]]
        if same:
            del repo[n if n in same else same[0]]
            del table[n]
    rows = []
    for n, bits in table.items():
        if n in repo:
            rows.append((bits[0], "%s field %s: table %s, repo %s" % (label, n, _span(bits), _span(repo.pop(n)))))
        else:
            rows.append((bits[0], "%s field %s: only in table, %s" % (label, n, _span(bits))))
    rows += [(b[0], "%s field %s: only in repo, %s" % (label, n, _span(b))) for n, b in repo.items()]
    return [text for _, text in sorted(rows, key=lambda r: (-r[0], r[1]))]


def compare(table_path, specs, prefix=None, only=None):
    """(report text, True when something disagrees)."""
    table = hwr2perl.parse(table_path)
    mine = _table_side(table, hwr2perl.to_unit(table, "table", only=only)[0], prefix)
    theirs = [e for s in specs for e in load_registers(s)]
    skipped = [e for e in theirs if e["indexed"]]
    pairs, missing, extra = _match(mine, [e for e in theirs if not e["indexed"]])
    out = {s: [] for s in SECTIONS + NOTES}
    out["only in table"] = ["0x%x %s" % (t["address"], t["label"])
                            for t in sorted(missing, key=lambda t: (t["address"], t["label"]))]
    out["only in repo"] = ["0x%x %s" % (e["address"], e["label"])
                           for e in sorted(extra, key=lambda e: (e["address"], e["label"]))]
    for t, e, named in pairs:
        label, a, b = t["label"], t["reg"], e["reg"]
        if not named:
            out["name differs"].append("0x%x table %s, repo %s" % (t["address"], label, e["label"]))
        elif t["address"] != e["address"]:
            out["address differs"].append("%s: table 0x%x, repo 0x%x (%s)" % (label, t["address"], e["address"], e["label"]))
        if a.get("fields") and not b["fields"]:
            out["repo records no fields"].append(label)
        else:
            out["field layout differs"] += _fields(label, a.get("fields", {}), b["fields"])
        if "reset" not in a:
            continue
        if not isinstance(b["reset"], int):
            out["reset not recorded in repo"].append("%s: table 0x%x" % (label, a["reset"]))
            continue
        stated = t["reset_bits"] & mask(min(a["width"], b["width"]))
        if (a["reset"] ^ b["reset"]) & stated:
            out["reset differs"].append("%s: table 0x%x, repo 0x%x, compared bits 0x%x" % (label, a["reset"], b["reset"], stated))
    lines = ["table: %s sha256 %s" % (table.filename, table.sha256)]
    lines += ["repo: %s" % s for s in specs]
    lines.append("registers: table %d, repo %d, matched %d" % (len(mine), len(theirs) - len(skipped), len(pairs)))
    if skipped:
        lines.append("not compared, register-index space: %d" % len(skipped))
    if not table.has_reset:
        lines.append("resets not compared: %s" % hwr2perl.NO_RESET)
    for s in SECTIONS + NOTES:
        lines += ["", "%s: %d" % (s, len(out[s]))] + ["  " + x for x in out[s]]
    return "\n".join(lines) + "\n", any(out[s] for s in SECTIONS)


def _field_changes(table, repo, label, warn):
    """(added, moved, removed names) taking the repo's fields to the table's."""
    new, old = dict(table), dict(repo)
    for same_name in (True, False):
        for n in list(new):
            hit = next((o for o, f in old.items() if f["bits"] == new[n]["bits"] and (o == n or not same_name)), None)
            if hit:
                if hit != n:
                    warn("%s: table field %s is %s in the base; kept the base name" % (label, n, hit))
                del new[n], old[hit]
    moved = {n: new.pop(n) for n in list(new) if n in old}
    for n in moved:
        del old[n]
    claimed = [f["bits"] for f in [*moved.values(), *new.values()]]
    removed = []
    for n, f in old.items():
        if any(f["bits"][1] <= hi and lo <= f["bits"][0] for hi, lo in claimed):
            removed.append(n)
            warn("%s: removed base field %s, the table's fields overlap it" % (label, n))
        else:
            warn("%s: base field %s is not in the table; kept" % (label, n))
    for n in [n for n in new if n in repo and n not in removed]:
        warn("%s: table field %s imported as %s_dup, the base uses that name for other bits" % (label, n, n))
        new[n + "_dup"] = new.pop(n)
    return new, moved, removed


def to_overlay(table, base_path, prefix=None, base=0, only=None, grade="established"):
    """(overlay of the unit file `base_path` as a dict for emit_overlay, warnings).

    Only what the table states differently is written; the base's prose, access and names stay."""
    doc = _read(base_path)
    errs = schema.validate(schema.UNIT, doc, base_path)
    if errs:
        raise ValueError("not a usable base register map: %s" % "; ".join(errs))
    u = normalize(doc)
    prefix = prefix or u["prefix"]
    unit, warnings = hwr2perl.to_unit(table, "overlay", prefix, base, only, grade)
    warn = warnings.append
    source = unit["from"]
    pairs, fresh, _ = _match(_table_side(table, unit, prefix, prefix), [e for e in _elements(u, 0) if not e["indexed"]])
    ov = {"import": u["unit"], "remove": [], "patch": {}, "add": {"registers": {}}}
    for t, e, named in pairs:
        reg, have, name = t["reg"], e["reg"], e["name"]
        label = "%s (%s)" % (t["label"], name)
        cite = reg["cite"]
        if not named:
            warn("%s: matched by address only; kept the base name" % label)
        props = {}
        if e["address"] != t["address"]:
            props["offset"] = t["address"]
        theirs = reg.get("fields", {})
        added, moved, removed = _field_changes(theirs, have["fields"], label, warn)
        if any(f["bits"][0] >= have["width"] for f in theirs.values()):
            props["width"] = reg["width"]
            warn("%s: widened to %d bits to hold the table's fields" % (label, reg["width"]))
        claimed = 0
        for f in [*added.values(), *moved.values()]:
            claimed |= mask(f["bits"][0] - f["bits"][1] + 1) << f["bits"][1]
        if have.get("rsvd", 0) & claimed:
            props["rsvd"] = have["rsvd"] & ~claimed
        if "offset" in props or "width" in props:
            props["grade"] = grade
        if "reset" in reg:
            old, new = have["reset"], reg["reset"]
            if isinstance(old, int):
                stated = t["reset_bits"] & mask(reg["width"])
                new = old & ~stated | new & stated
            if new != old:
                props.update(reset=new, reset_grade=grade, reset_from=source)
        if e["address"] != t["address"] or "width" in props or "reset" in props:
            props["cite"] = cite
        for line in reg.get("notes", "").split("\n"):
            words = line.split()
            if words[:1] == ["field"] and words[2:3] == ["mode"] and words[1] in added:
                added[words[1]] = dict(added[words[1]], notes="mode %s" % words[3])
        if e["reg"]["count"] > 1:
            if props or added or moved or removed:
                warn("%s: differs from an element of the base's %s array; not written" % (label, name))
            continue
        if props:
            ov["patch"]["registers.%s" % name] = props
        ov["remove"] += ["registers.%s.fields.%s" % (name, n) for n in removed]
        for n, f in moved.items():
            ov["patch"]["registers.%s.fields.%s" % (name, n)] = {"bits": f["bits"], "grade": grade, "from": source, "cite": cite}
        if added:
            ov["add"]["registers"][name] = {"fields": _by_bit({n: dict(f, **{"from": source, "cite": cite}) for n, f in added.items()})}
    for t in fresh:
        reg = dict(t["reg"], **{"from": source})
        if "fields" in reg:
            reg["fields"] = _by_bit(reg["fields"])
        ov["add"]["registers"][t["name"]] = reg
    return ov, warnings


def _by_bit(fields):
    return dict(sorted(fields.items(), key=lambda kv: -kv[1]["bits"][0]))
