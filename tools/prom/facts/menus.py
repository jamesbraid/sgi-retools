"""Records a PROM builds in RAM: found from the stores that put a known label's address into them."""
from .. import layouts
from .space import phys


def find(space, writes, st):
    """The run-time record array st describes: stores of anchor-string pointers, grouped by address, completed with the
    other stores into each record. A table dict or None."""
    label = st.field(st.anchor)
    hits = sorted((w for w in writes if w.size == st.ptr_size and w.value and space.cstring(w.value) in st.anchor_names),
                  key=lambda w: w.addr)
    runs, run = [], []
    for w in hits:
        if run and w.addr - run[-1].addr != st.size:
            runs.append(run)
            run = []
        run.append(w)
    runs.append(run)
    best = max(runs, key=len)
    if len(best) < st.min_entries or len({space.cstring(w.value) for w in best}) < st.min_anchors:
        return None
    base = best[0].addr - label.offset
    recs, first = [], best[0]
    by_addr = {}
    for w in writes:
        by_addr.setdefault(w.addr, w)
    for i in range(len(best)):
        rec = {}
        for f in st.fields:
            w = by_addr.get(base + i * st.size + f.offset)
            if w is not None:
                rec[f.name] = space.cstring(w.value) if f.match == 'string' else w.value
        recs.append(rec)
    return {'writes': best, 'records': recs, 'base': base}
