"""Load and check a repo's device map: devices/address-map.toml (or devices/address-map.<family>.toml).

One [[region]] per window a platform decodes: where a unit, RAM, flash, ROM or a bus slot sits. Keys:

    platform  board or platform name       base      integer, in the region's space
    name      unique per platform + space  length    optional; absent means no page states an extent
    unit      a register-map unit or "none"    space  "physical" (default) or "node-local" (offset added to a node's base)
    kind      registers, ram, flash, rom or bus      base_formula  optional text: how a node's base is formed
    grade     established, inferred or unknown       note   optional text
    from      path[#anchor] of the page that states it, or a list of them

Regions with a length may nest (INT2 inside its HPC1 window) but not partly overlap. Every problem is collected.
"""
import glob
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    sys.exit('error: Python 3.11 or newer is required (tomllib)')

from . import loader, schema as s  # noqa: E402

KINDS = ("registers", "ram", "flash", "rom", "bus")
SPACES = ("physical", "node-local")

REGION = s.Obj({
    "platform": s.Str(r"^[a-z0-9][a-z0-9-]*$"), "name": s.Str(minlen=1), "base": s.UINT, "length": s.Int(1),
    "space": s.Choice(*SPACES), "base_formula": s.Str(minlen=1), "unit": s.Str(minlen=1),
    "kind": s.Choice(*KINDS), "grade": s.GRADE, "from": s.Any(s.SOURCE, s.Arr(s.SOURCE, 1)), "note": s.TEXT,
}, required=("platform", "name", "base", "unit", "kind", "grade", "from"))


def map_files(root):
    return sorted(glob.glob(os.path.join(root, "devices", "address-map*.toml")))


def _slugs(path):
    """The anchors a markdown page's headings give (lowercase, punctuation dropped, spaces to hyphens)."""
    out = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"#{1,6}\s+(.*?)\s*#*\s*$", line)
            if m:
                out.add(re.sub(r"\s", "-", re.sub(r"[^\w\s-]", "", m.group(1).lower())))
    return out


def _check_from(root, where, ref, errs):
    path, _, anchor = ref.partition("#")
    full = os.path.join(root, path)
    if not os.path.isfile(full):
        errs.append("%s: from %r: no file %s" % (where, ref, path))
    elif anchor and path.endswith(".md") and anchor not in _slugs(full):
        errs.append("%s: from %r: no heading gives anchor #%s" % (where, ref, anchor))


def _check_overlaps(where, regions, errs):
    """Within one platform and space: no equal extents, no partial overlaps."""
    spans = sorted(((r["base"], r["base"] + r["length"], r["name"]) for r in regions if "length" in r),
                   key=lambda t: (t[0], -t[1]))
    for i, (b, e, n) in enumerate(spans):
        for b2, e2, n2 in spans[i + 1:]:
            if b2 >= e:
                break
            if e2 > e or (b2, e2) == (b, e):
                errs.append("%s: %r (0x%x-0x%x) overlaps %r (0x%x-0x%x) without nesting in it" % (where, n, b, e - 1, n2, b2, e2 - 1))


def check(root, path, units):
    """Errors for one map file, empty when it is clean. units: the repo's register-map unit names."""
    rel = os.path.relpath(path, root)
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        return ["%s: %s" % (rel, e)]
    errs = ["%s: unknown top-level key %r" % (rel, k) for k in doc if k != "region"]
    regions = doc.get("region", [])
    if not isinstance(regions, list) or not regions:
        return errs + ["%s: needs at least one [[region]]" % rel]
    seen, groups = set(), {}
    for i, r in enumerate(regions):
        where = "%s: region[%d]" % (rel, i)
        n = len(errs)
        REGION.check(r, where, errs)
        if len(errs) > n:
            continue
        where = "%s: %s %r" % (rel, r["platform"], r["name"])
        space = r.get("space", "physical")
        if (r["platform"], space, r["name"]) in seen:
            errs.append("%s: name repeats in space %s" % (where, space))
        seen.add((r["platform"], space, r["name"]))
        if r["base"] + r.get("length", 0) > 1 << 64:
            errs.append("%s: runs past 2**64" % where)
        if "base_formula" in r and space != "node-local":
            errs.append("%s: base_formula needs space = \"node-local\"" % where)
        if r["unit"] != "none" and r["unit"] not in units:
            errs.append("%s: unit %r is not a register-map unit" % (where, r["unit"]))
        for ref in [r["from"]] if isinstance(r["from"], str) else r["from"]:
            _check_from(root, where, ref, errs)
        groups.setdefault((r["platform"], space), []).append(r)
    for (platform, space), rs in sorted(groups.items()):
        _check_overlaps("%s: %s/%s" % (rel, platform, space), rs, errs)
    return errs


def check_repo(root):
    files = map_files(root)
    units = set(loader.load_repo(root).units) if files and loader.has_defs(root) else set()
    return [e for p in files for e in check(root, p, units)]
