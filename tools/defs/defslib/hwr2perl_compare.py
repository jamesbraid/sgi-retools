"""Report how register maps differ from an hwr2perl table, as stable text."""
import os
import tomllib

from . import hwr2perl, loader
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
        u = normalize(doc)
        prefixes = {u["prefix"].lower(), (u.get("block") or u["prefix"]).lower()}
        out = []
        for name, r in u["registers"].items():
            for i in range(r["count"]):
                n = "%s_%d" % (name, i) if r["count"] > 1 else name
                out.append({"label": "%s.%s" % (u["unit"], n), "names": [n] + sorted("%s_%s" % (p, n) for p in prefixes),
                            "address": base + r["offset"] + i * r["stride"], "reg": r,
                            "indexed": unit_size(u, r) != r["width"] // 8})
    except KeyError as e:
        raise ValueError("%s: cannot load as a register map: %s" % (path, e)) from None
    return out


def _table_side(table, prefix, only):
    unit, _ = hwr2perl.to_unit(table, "table", only=only)
    known = {hwr2perl.short_name(r.name, None): r for r in table.registers}
    out = []
    for name, reg in unit["registers"].items():
        src = known[name[:-4] if name.endswith("_dup") else name]
        out.append({"label": src.name, "names": [name, hwr2perl.short_name(src.name, prefix)],
                    "address": reg["offset"], "reg": reg, "reset_bits": src.reset_bits})
    return out


def _match(table, repo):
    """(pairs, table left, repo left): by name, then the rest by address."""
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
            pairs.append((t, free.pop(ids.pop(0)), False))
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
    mine = _table_side(table, prefix, only)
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
    for s in SECTIONS + NOTES:
        lines += ["", "%s: %d" % (s, len(out[s]))] + ["  " + x for x in out[s]]
    return "\n".join(lines) + "\n", any(out[s] for s in SECTIONS)
