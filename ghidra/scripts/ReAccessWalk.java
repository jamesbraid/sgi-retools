// One record per load or store whose address resolves to a constant outside the program's own memory (a
// device), from the instructions and their raw p-code, not from the decompiler. A plain helper class:
// scripts call ReAccessWalk.walk.
//   op          load, store, or rmw: a load, operations on its value, and a store of it to the same address
//               and width in one basic block, which is one record at the store, with loadSite
//   addressing  absolute     the address is built from constants in the function
//               base+offset  the base was loaded from a word of the image (base) and a displacement was added
//   value       on a store or rmw, what was stored: 0xHEX for a constant, load@0xSITE[,load@0xSITE] for a value that came
//               from loads in the same block, ? otherwise
//   uses        on a load or rmw, the operations in the same block that meet the loaded value with a constant, in
//               order and without repeats (at most MAX_USES), such as "and 0xff", "eq 0x3", "sub 0x7b2", "ltu 0x10"
//               (the loaded value is on the left: "ltu 0x10" is value < 0x10). Operations on a value derived from
//               the load count, so a chain "and 0xff" then "eq 0x3" lists both. A word read through a loaded pointer is
//               a new load, not a use of the pointer, and an addressing mode's own add is not an add. They are the walk's
//               own observations, as established as the address.
// A modify that crosses a branch is a load and a store. physical comes from RePhysical. site is the
// instruction's address, except that an access in a branch delay slot is at the branch: Ghidra gives the slot's
// p-code to it.
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class ReAccessWalk {
    public static final class Access {
        public final Address site;
        public final Address function;
        public final long address;
        public final long physical;
        public final int width;
        public final String op;
        public final String addressing;
        public final Address base;      // null unless base+offset
        public final Address loadSite;  // null unless rmw
        public final String value;      // "" on a load
        public final List<String> uses; // empty on a plain store
        public String window = "";      // flow walk, addressing mapping: the named window address is an offset in
        public boolean block = true;    // the block walk finds the same record; false needs the flow walk

        Access(Address site, Address function, long address, long physical, int width, String op,
               String addressing, Address base, Address loadSite, String value, List<String> uses) {
            this.site = site; this.function = function; this.address = address; this.physical = physical;
            this.width = width; this.op = op; this.addressing = addressing; this.base = base; this.loadSite = loadSite;
            this.value = value; this.uses = uses;
        }
    }

    public static final int MAX_USES = 8;
    /** An unknown index added to a smaller constant than this is a structure offset, not a table base. */
    private static final long MIN_INDEXED = 0x10000;

    private ReAccessWalk() {}

    private static String value(ReBlockEval.Val v) {
        if (v.known) return "0x" + Long.toHexString(v.value);
        if (v.choices != null) {
            StringBuilder b = new StringBuilder();
            for (long c : v.choices) b.append(b.length() > 0 ? "|" : "").append("0x").append(Long.toHexString(c));
            return b.toString();
        }
        List<Long> sites = new ArrayList<>(v.loads);
        if (sites.isEmpty()) return "?";
        java.util.Collections.sort(sites);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < sites.size() && i < 4; i++) b.append(i > 0 ? "," : "").append("load@0x").append(Long.toHexString(sites.get(i)));
        return b.toString();
    }

    public static List<Access> walk(Program program, Function f) {
        return walk(program, f, null, null);
    }

    /** The flow walk's records, with mapping and indexed addresses; unplaced[0] counts accesses it cannot address. */
    public static List<Access> walkFlow(Program program, Function f, ReBlockEval.Seeds seeds, int[] unplaced) {
        Set<String> block = new HashSet<>();
        for (Access x : walk(program, f)) block.add(x.site + " " + x.address + " " + x.width + " " + x.value);
        List<Access> out = walk(program, f, seeds, unplaced);
        for (Access x : out)
            x.block = x.window.isEmpty() && block.contains(x.site + " " + x.address + " " + x.width + " " + x.value);
        return out;
    }

    private static List<Access> walk(Program program, Function f, ReBlockEval.Seeds seeds, int[] unplaced) {
        List<Access> out = new ArrayList<>();
        Map<Long, List<Access>> loads = new HashMap<>();   // a load site to the records it made
        Map<Long, List<Access>> byLoad = new HashMap<>();  // a load site to the records that now stand for it
        ReBlockEval eval = new ReBlockEval(program);
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        boolean flow = seeds != null;
        ReBlockEval.Listener listener = new ReBlockEval.Listener() {
            // The device addresses an address value names, each with how it is known.
            private List<String[]> places(ReBlockEval.Val a) {
                List<String[]> places = new ArrayList<>();
                if (a.known) {
                    if (!eval.inImage(a.value, space))
                        places.add(new String[] {Long.toString(a.value), a.source >= 0 ? "base+offset" : "absolute", ""});
                } else if (a.choices != null) {
                    for (long c : a.choices)
                        if (!eval.inImage(c, space)) places.add(new String[] {Long.toString(c), "absolute", ""});
                } else if (flow && a.window != null && !a.window.equals(ReBlockEval.STACK)) {
                    places.add(new String[] {Long.toString(a.value), "mapping", a.window});
                } else if (flow && a.partial && Long.compareUnsigned(a.value, MIN_INDEXED) >= 0 && !eval.inImage(a.value, space)) {
                    places.add(new String[] {Long.toString(a.value), "indexed", ""});
                }
                return places;
            }

            private Access record(Address site, ReBlockEval.Val a, String[] place, int size, String op, Address loadSite,
                                  String value, List<String> uses) {
                long at = Long.parseLong(place[0]);
                Access x = new Access(site, f.getEntryPoint(), at,
                    RePhysical.toPhysical(program.getLanguage().getProcessor(), at), size, op, place[1],
                    place[1].equals("base+offset") ? space.getAddress(a.source) : null, loadSite, value, uses);
                x.window = place[2];
                return x;
            }

            private void count(ReBlockEval.Val a) {
                if (unplaced != null && !a.known && a.choices == null && a.window == null
                    && !(a.partial && Long.compareUnsigned(a.value, MIN_INDEXED) >= 0)) unplaced[0]++;
            }

            @Override
            public void load(Address site, ReBlockEval.Val a, int size) {
                count(a);
                for (String[] place : places(a)) {
                    Access x = record(site, a, place, size, "load", null, "", new ArrayList<>());
                    out.add(x);
                    loads.computeIfAbsent(site.getOffset(), k -> new ArrayList<>()).add(x);
                    byLoad.computeIfAbsent(site.getOffset(), k -> new ArrayList<>()).add(x);
                }
            }

            @Override
            public void use(Address site, String op, long constant, java.util.Set<Long> from) {
                String u = op + " 0x" + Long.toHexString(constant);
                for (long l : from)
                    for (Access x : byLoad.getOrDefault(l, List.of()))
                        if (x.uses.size() < MAX_USES && !x.uses.contains(u)) x.uses.add(u);
            }

            @Override
            public void store(Address site, ReBlockEval.Val a, ReBlockEval.Val v, int size, int block) {
                count(a);
                for (String[] place : places(a)) {
                    long at = Long.parseLong(place[0]);
                    // The nearest earlier load of the same address and width in this block whose value was changed.
                    Access pair = null;
                    if (v.modified) {
                        for (long l : v.loads)
                            for (Access ld : loads.getOrDefault(l, List.of()))
                                if (ld.address == at && ld.window.equals(place[2]) && ld.width == size
                                    && eval.blockOfLoad(l) == block
                                    && (pair == null || l > pair.site.getOffset())) pair = ld;
                    }
                    if (pair != null) {
                        out.remove(pair);
                        loads.get(pair.site.getOffset()).remove(pair);
                        Access m = record(site, a, place, size, "rmw", pair.site, value(v), pair.uses);
                        byLoad.get(pair.site.getOffset()).replaceAll(x -> x.address == at ? m : x);
                        out.add(m);
                        continue;
                    }
                    out.add(record(site, a, place, size, "store", null, value(v), new ArrayList<>()));
                }
            }
        };
        if (flow) eval.walkFlow(f, seeds, listener); else eval.walk(f, listener);
        return out;
    }

    /** Every function's accesses, sorted by site. */
    public static List<Access> walk(Program program, TaskMonitor monitor) throws Exception {
        List<Access> all = new ArrayList<>();
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (f.isExternal() || f.isThunk()) continue;
            all.addAll(walk(program, f));
        }
        all.sort(Comparator.comparing((Access a) -> a.site));
        return all;
    }
}
