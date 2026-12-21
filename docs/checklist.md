# Device behaviour checklist

A device page (`devices/<unit>/README.md`) answers fourteen questions about how the hardware behaves. Register
inventories alone do not: they say what exists, not what a driver or model needs to know.

1. register map
2. reset values
3. bring-up sequence
4. interrupts
5. DMA and descriptor formats
6. byte order
7. error behaviour
8. timing and ordering
9. revision differences
10. software expectations (IRIX, PROM, Linux)
11. pixel formats and arithmetic: texel and pixel layouts, blend, dither, rounding
12. algorithms: device-specific computations such as packet filters, hashes and CRCs
13. errata and driver workarounds
14. board wiring: GPIO and pin assignments, which interrupt pin goes where on each board

## Marking a page

Add a `## Behaviour checklist` section with a two-column table, one row per question, named as above. The
second cell is one of:

- a link to where the page answers it: a heading on the page (`#interrupts`) or a sibling page with an
  anchor (`dma.md#descriptor-layout`). The file and the heading must exist, so a renamed heading fails.
- `Not applicable: <reason>`
- `Unknown: <what is not known>; would be settled by <route>`

```markdown
## Behaviour checklist

| Section | Answer |
|---|---|
| register map | [Register inventory](#register-inventory) |
| reset values | Unknown: no code relies on one; would be settled by a PROM reading before first write |
| DMA and descriptor formats | Not applicable: the chip has no bus master |
| ... | ... |

Checklist: complete
```

Questions 11 and 12 apply to few devices. One line in the section marks several at once, in place of rows:
`Not applicable (algorithms, pixel formats and arithmetic): <reason>`. A row for the same section wins.

A row that is missing, has a dead link, or says `Unknown:` without a route counts as absent. A row
that says `Unknown:` anywhere counts as unknown even beside a link. Existing
headings need no renaming; the table points at them.

`Checklist: complete` in that section declares the page done. Leave it out while the page is in progress.

## Recording a cold read

A page can end with a `## Cold read` section holding a line that reads
`Last read at <commit> on <YYYY-MM-DD>: <N> gaps fixed, <M> hardware-only, <K> model approximations listed below.`,
followed by one bullet per model approximation. A read that skipped part of the page adds `Partial:` and what it
skipped to that line, and the report lists the page as partial rather than current. Otherwise the report marks the page current when its text outside that
section is unchanged since the commit that wrote the stamp line, stale when it was edited after that, and none when
there is no section. A repository that wants `--check` to fail a complete page without a current cold read sets
`{"require_cold_read": true}` in `tools/config/checklist.json`.

## Checking

```sh
retools/tools/re-run python3 retools/tools/checklist.py            # report
retools/tools/re-run python3 retools/tools/checklist.py --check    # fail on a complete page with an absent row
```

The report counts filled, not applicable, unknown and absent sections per page and in total, adds the cold read
counts with the stale and unread pages, then lists the devices with no checklist table: the to-do list.
`--check` fails only for pages that declare themselves complete, so a repository
can run it in CI as a report first and rely on it once it is done.
