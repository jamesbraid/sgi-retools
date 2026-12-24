"""Read the register and bit tables of QEMU's SGI manual pages into register tables.

The table, offset and reset-value readers are the QEMU tree's own (scripts/ci/sgi-docs-model-check.py and
sgi-register-tables.py), loaded from the checkout given, so the two sides of the comparison read a page as
QEMU's checks do. No C is read.
"""
import importlib.machinery
import importlib.util
import os
import re
import sys

PAGES = "docs/system/mips/sgi"
NAME_COLUMNS = ("name", "register", "registers", "block", "region", "field")
BANK = re.compile(r",? *bank (\d)$")
# whole words only: "R, W1C" is one register with two operations
EACH = {"read": "r", "write": "w", "read/write": "rw", "ro": "r", "wo": "w", "rw": "rw"}
OFFSET_COLUMNS = ("offset", "window offset")
WIDTHS = (8, 16, 32, 64)
RANGE = re.compile(r"(0x[0-9a-fA-F]+)\s*(?:-|to)\s*(0x[0-9a-fA-F]+)$")


def plain(cell):
    cell = re.sub(r":\w+:`[^`]*`", "", cell)
    return " ".join(cell.replace("``", "").replace("`", "").replace("*", "").split())


class Qemu:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        sys.path.insert(0, os.path.join(self.root, "scripts"))
        self.model = self._load("sgi_docs_model_check", "scripts/ci/sgi-docs-model-check.py")
        self.regs = self._load("sgi_register_tables", "scripts/ci/sgi-register-tables.py")

    def _load(self, name, rel):
        loader = importlib.machinery.SourceFileLoader(name, os.path.join(self.root, rel))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
        loader.exec_module(module)
        return module

    def pages(self):
        base = os.path.join(self.root, PAGES)
        for d, _, files in os.walk(base):
            for f in sorted(files):
                if f.endswith(".rst"):
                    yield os.path.relpath(os.path.join(d, f), base)

    def tables(self, page):
        """(heading path, marker options or None, table) for every list-table of a page."""
        with open(os.path.join(self.root, PAGES, page), encoding="utf-8") as f:
            text = f.read()
        lines = text.split("\n")
        marked, _ = self.regs.markers(lines)
        heads, levels, path = [], [], []
        for i in range(1, len(lines)):
            under = lines[i].rstrip()
            title = lines[i - 1].rstrip()
            if len(under) >= 3 and len(set(under)) == 1 and under[0] in "=-~^\"'" and title and title[0] != " " \
                    and len(under) >= len(title) and len(set(title)) > 1:
                if under[0] not in levels:
                    levels.append(under[0])
                path = path[:levels.index(under[0])] + [plain(title)]
                heads.append((i, "/".join(path)))
        for table in self.model.tables(page, text):
            heading = next((h for n, h in reversed(heads) if n < table.line), "")
            options = None
            for _, marker in marked.get(table.line, []):
                try:
                    options = self.regs.parse_marker(marker)
                    break
                except self.regs.Error:
                    pass
            yield heading, options, table

    def access(self, cell):
        """(r, w, rw or None; write-one-to-clear; clear-on-read) from an Access cell."""
        text = plain(cell).lower()
        w1c = "w1c" in text or "write one to clear" in text
        cor = "read-to-clear" in text or "clear-on-read" in text or "read clears" in text
        head = re.split(r"[;,(]", text)[0].strip()
        words = {"r": "r", "ro": "r", "read": "r", "read-only": "r", "read only": "r",
                 "w": "w", "wo": "w", "write": "w", "write-only": "w",
                 "rw": "rw", "r/w": "rw", "read/write": "rw", "r/w1c": "rw"}
        access = words.get(head)
        if access == "r" and (re.search(r"\b(read|r)\b\s*[,/]\s*(write|w\b|w1[cs])", text) or w1c):
            access = "rw"
        return access, w1c, cor

    def offsets(self, cell, width, options):
        """[(offset, end or None)] for an Offset cell; raises the QEMU reader's Error."""
        options = options or {}
        # not plain(): "0x1c*n" needs its asterisk
        text = " ".join(re.sub(r":\w+:`[^`]*`|`", "", cell).split()).lstrip("+")
        text = re.sub(r"(?<=[0-9a-fA-F])_(?=[0-9a-fA-F])", "", text)
        text = re.sub(r"\b([0-9A-Fa-f]{2})h\b", r"0x\1", text).replace("+0x", "0x" if cell.lstrip("`").startswith("+") else "+0x")
        out = []
        for part in text.split(",") if RANGE.search(text.split(",")[0].strip()) else [text]:
            m = RANGE.match(part.strip())
            # A range with no stated width, or a long one, is a block rather than that many registers.
            if m and (not width or int(m.group(2), 16) - int(m.group(1), 16) >= 64 * width // 8):
                out.append((int(m.group(1), 16), int(m.group(2), 16)))
                continue
            out += [(n, None) for n in self.regs.offsets(part.strip(), width or 32, options.get("count"),
                                                        options.get("stride"), options.get("units"))]
        return out

    def reset(self, cell, options):
        kind, got = self.regs.reset_value(cell, (options or {}).get("variant"))
        if kind == "value":
            return [got] if got is not None else []
        return got if kind == "list" else []

    def rows(self, page, table, options, rule):
        """Register rows of one table, and the rows that could not be read as (line, why)."""
        header = [h.strip().lower() for h in table.header]
        col = lambda *names: next((header.index(n) for n in names if n in header), None)
        c_off, c_name = col(*OFFSET_COLUMNS), col(*NAME_COLUMNS)
        c_reset, c_width, c_access = col("reset", "spec reset"), col("width"), col("access")
        out, unread = [], []
        if "count" in rule:
            options = dict(options or {}, count=rule["count"])
        for line, cells in table.rows:
            if len(cells) < len(header):
                unread.append((line, "short row"))
                continue
            widths = [int(w) for w in re.findall(r"\d+", plain(cells[c_width]))] if c_width is not None else []
            if not widths and options and options.get("width"):
                widths = [options["width"]]
            per_offset = "/" in cells[c_width] if c_width is not None else False
            widths = [w for w in widths if w in WIDTHS]
            cell, space = cells[c_off], rule.get("space")
            bank = BANK.search(plain(cell))
            if bank:
                cell, space = BANK.sub("", plain(cell)), "bank" + bank.group(1)
            relative = plain(cell).startswith("+")
            bases = rule.get("relative") if relative and rule.get("relative") else rule.get("base", [0])
            try:
                where = self.offsets(cell, min(widths) if widths else None, options)
                resets = self.reset(cells[c_reset], options) if c_reset is not None else []
            except self.regs.Error as exc:
                unread.append((line, str(exc)))
                continue
            access, w1c, cor = self.access(cells[c_access]) if c_access is not None else (None, False, False)
            each = [plain(p).lower() for p in cells[c_access].split(",")] if c_access is not None else []
            if len(each) != len(where) or len(where) < 2 or not all(p in EACH for p in each):
                each = None
            name = plain(cells[c_name]) if c_name is not None else "@" + plain(cells[c_off])
            for base in bases:
                for i, (off, end) in enumerate(where):
                    row = {"kind": "register", "name": name, "offset": base + off, "count": 1,
                           "space": space, "at": "%s/%s:%d" % (PAGES, page, line)}
                    if end is not None:
                        row["end"] = base + end
                    if widths:
                        if per_offset and len(widths) == len(where):
                            row["width"] = widths[i]
                        else:
                            row["widths"] = sorted(set(widths))
                    if each:
                        row["access"] = EACH[each[i]]
                    elif access:
                        row["access"] = access
                    if resets and len(resets) in (1, len(where)):
                        row["reset"] = resets[i if len(resets) > 1 else 0]
                    if w1c:
                        row["w1c"] = True
                    if cor:
                        row["cor"] = True
                    out.append(row)
        return out, unread

    def bit_rows(self, page, table, register=None):
        """Field rows of a bit table. A Register column names each row's register, else `register` does."""
        header = [h.strip().lower() for h in table.header]
        c_bits = next(header.index(n) for n in ("bits", "bit") if n in header)
        c_reg = header.index("register") if "register" in header else None
        c_name = next((header.index(n) for n in ("field", "name", "source", "cause", "event", "meaning", "function") if n in header), None)
        out, unread = [], []
        for line, cells in table.rows:
            if len(cells) < len(header):
                unread.append((line, "short row"))
                continue
            text = plain(cells[c_bits])
            reg = plain(cells[c_reg]) if c_reg is not None else register
            if not reg or not re.match(r"\d+(\s*(:|-|to|,)\s*\d+)*$", text):
                unread.append((line, "bits %r" % text))
                continue
            name = plain(cells[c_name]) if c_name is not None else "bits"
            if name.lower().startswith(("reserved", "not used", "unused")):
                continue
            for part in text.split(","):
                ends = [int(n) for n in re.findall(r"\d+", part)]
                out.append({"kind": "field", "name": "%s.%s" % (reg, name), "hi": max(ends), "lo": min(ends),
                            "at": "%s/%s:%d" % (PAGES, page, line)})
        return out, unread
