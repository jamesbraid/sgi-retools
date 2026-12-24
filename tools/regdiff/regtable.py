"""The register table both sides are read into: the flat JSON defs-gen writes (schema defs-flat/1).

A loaded row gains "at" (file:line). A table read from documentation may also carry, on a register row,
"widths" (the access widths allowed), "end" (last offset of a block the row stands for) and "w1c"/"cor" as
booleans; a field row is named REGISTER.field, as defs-gen names it.
"""
import json
import os
import re
import tomllib

SCHEMA = "defs-flat/1"


def load(path):
    with open(path, encoding="utf-8") as f:
        table = json.load(f)
    if table.get("schema") != SCHEMA:
        raise ValueError("%s: schema is %r, not %s" % (path, table.get("schema"), SCHEMA))
    return table


def load_unit(root, label, unit):
    """One RE repository's generated table for a unit, with file:line of each register and field."""
    table = load(os.path.join(root, "generated", "json", unit + ".json"))
    source = table["source"]
    # A revision overlay (registers.<rev>.toml) says only what it changes; the rest is in registers.toml.
    files = [source]
    folder, name = os.path.split(source)
    if name.startswith("registers.") and name != "registers.toml":
        files.insert(0, os.path.join(folder, "registers.toml"))
    heads, spaces = {}, {}
    for rel in files:
        try:
            with open(os.path.join(root, rel), encoding="utf-8") as f:
                text = f.read()
        except OSError:
            continue
        # Spaces counted in register numbers rather than bytes have no address to pair by.
        try:
            spaces.update(tomllib.loads(text).get("spaces", {}))
        except tomllib.TOMLDecodeError:
            pass
        found = {}
        for n, line in enumerate(text.split("\n"), 1):
            m = re.match(r"\s*\[(?:registers|words)\.([A-Za-z0-9_]+)(?:\.fields\.([a-z0-9_]+))?[\].]", line)
            if m:
                found.setdefault(".".join(x for x in m.groups() if x), "%s:%d" % (rel, n))
        heads.update(found)
    table["indexed"] = sorted(k for k, v in spaces.items() if v.get("unit") == "reg")
    for row in table["rows"]:
        where = heads.get(row["name"]) or heads.get(row["name"].split(".")[0]) or source + ":1"
        row["at"] = "%s/%s" % (label, where)
    return table
