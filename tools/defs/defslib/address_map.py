"""Load and check a repo's device map: devices/address-map.toml (or devices/address-map.<family>.toml).

One [[region]] per window a platform decodes: where a unit, RAM, flash, ROM or a bus slot sits. Keys:

    platform  board or platform name       base      integer, in the region's space
    name      unique per platform + space  length    optional; absent means no page states an extent
    unit      a register-map unit or "none"    space  "physical" (default) or "node-local" (offset added to a node's base)
    kind      registers, ram, flash, rom or bus      base_formula  optional text: how a node's base is formed
    grade     established, inferred or unknown       note   optional text
    from      path[#anchor] of the page that states it, or a list of them
    repo      optional: the sibling repository (a name in tools/config/inventory-siblings.json) whose
              register map holds `unit`; absent means this repository
    access_widths  optional list of bus access widths in bits (8, 16, 32, 64): for a window that takes
              widths other than its registers' own `width`

Regions with a length may nest (INT2 inside its HPC1 window) but not partly overlap. A unit must be a
register-map unit of its repository with a generated/json/<unit>.json. Every problem is collected.
"""
import glob
import json
import os
import re
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    sys.exit('error: Python 3.11 or newer is required (tomllib)')

from _layout import Layout, env_siblings  # noqa: E402

from . import loader, schema as s, siblings  # noqa: E402

KINDS = ("registers", "ram", "flash", "rom", "bus")
SPACES = ("physical", "node-local")
WIDTHS = (8, 16, 32, 64)
JSON_SCHEMA = "defs-flat/1"

REGION = s.Obj({
    "platform": s.Str(r"^[a-z0-9][a-z0-9-]*$"), "name": s.Str(minlen=1), "base": s.UINT, "length": s.Int(1),
    "space": s.Choice(*SPACES), "base_formula": s.Str(minlen=1), "unit": s.Str(minlen=1),
    "kind": s.Choice(*KINDS), "grade": s.GRADE, "from": s.Any(s.SOURCE, s.Arr(s.SOURCE, 1)), "note": s.TEXT,
    "repo": s.Str(r"^[a-z0-9][a-z0-9_-]*$"), "access_widths": s.Arr(s.Int(0, WIDTHS), 1),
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


class Scope:
    """The register-map units a map may name: this repository's, and a sibling's for a region with `repo`.

    A sibling is found the way the one-register-one-repository check finds it (--sibling, $RETOOLS_SIBLINGS,
    the inventory config, .cache/siblings/NAME, ../NAME) and must be one the pin file names."""

    def __init__(self, root, given=None, skip_siblings=False):
        self.layout = Layout(root)
        self.given = {**env_siblings(), **(given or {})}
        self.skip = skip_siblings
        self.pins = set(siblings.pinned_names(self.layout)) | set(self.given)
        self._cache = {}

    def find(self, repo):
        """(layout, unit names, error) for repo (None is this repository). Layout is None when skipped."""
        if repo not in self._cache:
            self._cache[repo] = self._load(repo)
        return self._cache[repo]

    def _load(self, repo):
        if repo is None:
            lay = self.layout
            return lay, (set(loader.load_repo(lay.root).units) if lay.has_defs() else set()), None
        if repo == os.path.basename(self.layout.root):
            return None, None, "repo %r is this repository: leave repo out" % repo
        if repo not in self.pins:
            return None, None, "repo %r is not in %s" % (repo, self.layout.sibling_pins)
        if self.skip:
            return None, None, None
        path = siblings.locate(self.layout, repo, self.given)
        if path is None:
            return None, None, ("sibling %s is not present or has no register maps (looked at %s): clone it into "
                                ".cache/siblings/%s (tools/setup-clone.sh), or pass --sibling %s=PATH, or "
                                "--skip-siblings" % (repo, ", ".join(siblings.candidates(self.layout, repo, self.given)),
                                                     repo, repo))
        sha = siblings.pinned_commit(self.layout, repo)
        if siblings.lacks_commit(path, sha):
            return None, None, "sibling %s at %s does not have its pinned commit %s: fetch it" % (repo, path, (sha or "")[:12])
        other = loader.load_repo(path)
        if other.errors:
            return None, None, "sibling %s at %s does not load (%d error(s), first: %s)" % (repo, path, len(other.errors), other.errors[0])
        return Layout(path), set(other.units), None


def _check_json(lay, unit, where, errs):
    """The generator reads generated/json/<unit>.json, so it must be there and be the flat schema."""
    rel = lay.gen_file("json", unit)
    try:
        with open(lay.path(rel), encoding="utf-8") as f:
            doc = json.load(f)
    except OSError:
        errs.append("%s: unit %r has no %s" % (where, unit, rel))
        return
    except ValueError as e:
        errs.append("%s: %s: %s" % (where, rel, e))
        return
    if not isinstance(doc, dict) or doc.get("schema") != JSON_SCHEMA:
        errs.append("%s: %s is not schema %s" % (where, rel, JSON_SCHEMA))


def _check_unit(r, where, scope, errs):
    repo = r.get("repo")
    if r["unit"] == "none":
        if repo:
            errs.append("%s: repo needs a unit" % where)
        return
    lay, units, err = scope.find(repo)
    if err:
        errs.append("%s: %s" % (where, err))
    elif lay is None:
        return  # sibling skipped
    elif r["unit"] not in units:
        errs.append("%s: unit %r is not a register-map unit%s" % (where, r["unit"], " of " + repo if repo else ""))
    else:
        _check_json(lay, r["unit"], where, errs)


def check(root, path, scope):
    """Errors for one map file, empty when it is clean. scope: a Scope for the repository."""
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
        _check_unit(r, where, scope, errs)
        widths = r.get("access_widths", [])
        if len(set(widths)) != len(widths):
            errs.append("%s: access_widths repeats a width" % where)
        if widths and r["unit"] == "none":
            errs.append("%s: access_widths needs a unit" % where)
        for ref in [r["from"]] if isinstance(r["from"], str) else r["from"]:
            _check_from(root, where, ref, errs)
        groups.setdefault((r["platform"], space), []).append(r)
    for (platform, space), rs in sorted(groups.items()):
        _check_overlaps("%s: %s/%s" % (rel, platform, space), rs, errs)
    return errs


def check_repo(root, given=None, skip_siblings=False):
    """Every problem in the repo's map files. given: {sibling name: path}, as --sibling gives it."""
    scope = Scope(root, given, skip_siblings)
    return [e for p in map_files(root) for e in check(root, p, scope)]
